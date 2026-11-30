// tl-exec evm.tl: the interpreter. ev_run is the one dispatch loop and the
// one place static gas is charged (op_gas[op], before the opcode runs);
// handlers add only dynamic costs, each through gp(GP_x). Undefined
// opcodes and INVALID halt exceptionally, which consumes all gas.
//
// Memory: one frame heap region allocated once; each call frame takes a
// mark on entry and releases it on exit (its output is first moved down to
// the mark, so the caller keeps it as return data). The heap is reset per
// transaction by tx.tl.

enum EvStatus {
    Ok,
    Revert,
    Err,
    Cont,
}

@deterministic;

// frame heap bytes (own MAP_NORESERVE mapping: 1024 frames of 1 MB memory
// fit); 512 MiB of wasm's static 4 GiB (tl0c/parse.tl TL_WASM)
const EV_FH = 8589934592 - TL_WASM * (8589934592 - 536870912);
const EV_MEMCAP = 67108864;    // EVM memory above this is treated as out of gas
const EV_NF = 22;
const EV_MAXDEPTH = 1024;
// The call cycle's @rec budget (ev_exec_frame, ev_run, ev_loop, ev_step,
// ev_call or ev_create, ev_do_create, ev_do_create1): at most 7 calls a
// frame, so EV_MAXDEPTH + 1 frames fit with room, and cf_depth stops a call
// first.
const EV_REC = 7200;
const EV_FUEL = 1099511627776;

var evm_unsupported: u64;
var ev_trace: u64;     // 1: print depth pc op gas sp per step (debug drivers); 2: alist.tl's access-list step hook; 3: struct log steps (trace.tl); 4: no output, fused pairs off (drivers/evm_fuse.tl)
var ev_inited: u64;
@range(140737488355328) var ev_fh: u64;
@range(EV_FH) var ev_ftop: u64;   // <= EV_FH
var ev_in: [u8; 256];
var ev_out: [u8; 256];
var ev_save: [u64; 22660];
@range(140737488355328) var ev_vals: u64;       // per-depth CALLVALUE words
@range(140737488355328) var ev_t: u64;          // scratch words ev_t + 32k, k < 16
@range(140737488355328) var ev_buf: u64;        // 256 scratch bytes
@range(67108864) var ev_moff: u64;     // <= EV_MEMCAP
var ev_r_gas: Gas;
var ev_r_out: u64;
var ev_r_len: Len;
// The exceptional halt of a top-level frame (node/rpc_call.tl names its
// reason for eth_call): set when a depth-0 frame ends in EvStatus.Err, with the
// opcode, gas left and stack height where ev_run stopped.
var ev_halt_set: u64;
var ev_halt_op: u64;
var ev_halt_gas: Gas;
var ev_halt_sp: u64;
var ev_halt_create: u64;  // a top-level create's deployed code was refused: 1 too large, 2 starts with 0xef, 3 deposit out of gas
// transaction context (set by tx.tl)
@range(140737488355328) var ev_env: u64;        // ENV_N words
var ev_origin: u64;     // account index
@range(140737488355328) var ev_price: PriceW;   // word
@range(140737488355328) var ev_blobfee: u64;    // word
@range(140737488355328) var ev_blobs: u64;      // blob hash words
var ev_nblobs: u64;
var ev_fork: u64;
var ev_logs: u64;
var ev_bh: u64;         // 256 big-endian block hashes by number % 256 (blocktest.tl), or 0
// current frame
var cf_pc: u64;
var cf_gas: Gas;
@range(2048) var cf_sp: u64;
var cf_stk: u64;
var cf_mem: u64;
var cf_mcap: u64;
var cf_mwords: u64;
var cf_code: u64;
var cf_clen: u64;
var cf_jd: u64;
@range(65535) var cf_self: u64;      // account indices, < SX_MAXA
@range(65535) var cf_caller: u64;
var cf_value: u64;
var cf_data: u64;
var cf_dlen: u64;
var cf_static: u64;
var ev_pc_static: u64;     // 1 while a precompile runs in a static context (read by tempo_precompile_call)
var ev_pc_delegate: u64;   // 1 while a precompile runs via DELEGATECALL / CALLCODE
var cf_rd: u64;
var cf_rdlen: u64;
var cf_depth: u64;
var cf_oaddr: u64;
var cf_olen: u64;

fn ev_io(lo: u64, hi: u64, i: u64, o: u64) -> u64 {
    let k = lo;
    while k <= hi fuel 256 {
        ev_in[k] = i;
        ev_out[k] = o;
        k = k + 1;
    }
    return 0;
}

fn ev_init_mem() -> u64 {
    ev_fh = rt_mmap(EV_FH);
    ev_ftop = 0;
    ev_vals = rt_alloc(32 * (EV_MAXDEPTH + 2));
    ev_t = rt_alloc(32 * 16);
    ev_buf = rt_alloc(256);
    ev_env = rt_alloc(32 * ENV_N);
    ev_price = rt_alloc(32);
    ev_blobfee = rt_alloc(32);
    ev_blobs = rt_alloc(32 * 64);
    ev_ch = rt_alloc(EV_CHB);
    return 0;
}

// Halting getters of the blocks ev_init_mem maps (each global's only
// assignment); 0 before ev_init.
// Word k of the transaction context.
@span(return, 32) fn ev_envw(k: u64) -> u64 {
    if ev_env == 0 || k >= ENV_N { rt_fatal(99); return 0; }
    return ev_env + 32 * k;
}

@span(return, 32) fn ev_pricep() -> u64 {
    if ev_price == 0 { rt_fatal(99); return 0; }
    return ev_price;
}

@span(return, 32) fn ev_blobfeep() -> u64 {
    if ev_blobfee == 0 { rt_fatal(99); return 0; }
    return ev_blobfee;
}

@span(return, 2048) fn ev_blobsp() -> u64 {
    if ev_blobs == 0 { rt_fatal(99); return 0; }
    return ev_blobs;
}

@span(return, 256) fn ev_bufp() -> u64 {
    if ev_buf == 0 { rt_fatal(99); return 0; }
    return ev_buf;
}

@once fn ev_init() -> u64 {
    if ev_inited == 1 {
        return 0;
    }
    ev_inited = 1;
    ev_init_mem();
    ev_io(0x01, 0x07, 2, 1);
    ev_io(0x08, 0x09, 3, 1);
    ev_io(0x0a, 0x0b, 2, 1);
    ev_io(0x10, 0x14, 2, 1);
    ev_io(0x15, 0x15, 1, 1);
    ev_io(0x16, 0x18, 2, 1);
    ev_io(0x19, 0x19, 1, 1);
    ev_io(0x1a, 0x1d, 2, 1);
    ev_io(0x1e, 0x1e, 1, 1);
    ev_io(0x20, 0x20, 2, 1);
    ev_io(0x30, 0x30, 0, 1);
    ev_io(0x31, 0x31, 1, 1);
    ev_io(0x32, 0x34, 0, 1);
    ev_io(0x35, 0x35, 1, 1);
    ev_io(0x36, 0x36, 0, 1);
    ev_io(0x37, 0x37, 3, 0);
    ev_io(0x38, 0x38, 0, 1);
    ev_io(0x39, 0x39, 3, 0);
    ev_io(0x3a, 0x3a, 0, 1);
    ev_io(0x3b, 0x3b, 1, 1);
    ev_io(0x3c, 0x3c, 4, 0);
    ev_io(0x3d, 0x3d, 0, 1);
    ev_io(0x3e, 0x3e, 3, 0);
    ev_io(0x3f, 0x40, 1, 1);
    ev_io(0x41, 0x48, 0, 1);
    ev_io(0x49, 0x49, 1, 1);
    ev_io(0x4a, 0x4a, 0, 1);
    ev_io(0x50, 0x50, 1, 0);
    ev_io(0x51, 0x51, 1, 1);
    ev_io(0x52, 0x53, 2, 0);
    ev_io(0x54, 0x54, 1, 1);
    ev_io(0x55, 0x55, 2, 0);
    ev_io(0x56, 0x56, 1, 0);
    ev_io(0x57, 0x57, 2, 0);
    ev_io(0x58, 0x5a, 0, 1);
    ev_io(0x5c, 0x5c, 1, 1);
    ev_io(0x5d, 0x5d, 2, 0);
    ev_io(0x5e, 0x5e, 3, 0);
    ev_io(0x5f, 0x7f, 0, 1);
    let n = 0;
    while n < 16 fuel 16 {
        ev_io(0x80 + n, 0x80 + n, n + 1, n + 2);
        ev_io(0x90 + n, 0x90 + n, n + 2, n + 2);
        n = n + 1;
    }
    n = 0;
    while n <= 4 fuel 5 {
        ev_io(0xa0 + n, 0xa0 + n, n + 2, 0);
        n = n + 1;
    }
    ev_io(0xf0, 0xf0, 3, 1);
    ev_io(0xf1, 0xf2, 7, 1);
    ev_io(0xf3, 0xf3, 2, 0);
    ev_io(0xf4, 0xf4, 6, 1);
    ev_io(0xf5, 0xf5, 4, 1);
    ev_io(0xfa, 0xfa, 6, 1);
    ev_io(0xfd, 0xfd, 2, 0);
    ev_io(0xff, 0xff, 1, 0);
    return 0;
}

@span(return, 32) @pre(k < 16) fn ev_tw(k: u64) -> u64 {
    if ev_t == 0 { rt_fatal(99); return 0; }
    return ev_t + 32 * k;
}

// Halting forms of trapping arithmetic the checker cannot bound (gas
// products and sums, the frame registers): each stops where the plain
// operator's trap would (tx.tl's tz_madd).
fn ev_mul(a: u64, b: u64) -> u64 {
    if mulhi(a, b) != 0 { rt_fatal(99); }
    return wmul(a, b);
}

fn ev_add(a: u64, b: u64) -> u64 {
    let s = wadd(a, b);
    if s < a { rt_fatal(99); }
    return s;
}

fn ev_sub(a: u64, b: u64) -> u64 {
    if a < b { rt_fatal(99); }
    return a - b;
}

// Pops n stack items (ev_run checked the op's inputs against ev_tab).
fn ev_pop(n: u64) -> u64 {
    if cf_sp < n { rt_fatal(99); }
    cf_sp = cf_sp - n;
    return 0;
}

// Steps pc by n.
fn ev_pc_add(n: u64) -> u64 {
    cf_pc = ev_add(cf_pc, n);
    return 0;
}

// Byte i of the n-byte buffer at p (code, a JUMPDEST map, memory,
// scratch), halting past n as an array index would.
@halts("unreviewed") @span(p, n) fn ev_ld8(p: u64, n: u64, i: u64) -> u64 {
    if i >= n { rt_fatal(99); }
    return load8(p + i);
}

@halts("unreviewed") @span(p, n) fn ev_st8(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n || v > 255 { rt_fatal(99); }
    store8(p + i, v);
    return 0;
}

// Trusted windows onto the running frame's code, JUMPDEST map and memory,
// and an account's code: each checks the length its caller binds against
// the frame register and returns the base as a span of that length.
@trusted("inside a frame cf_code is the analysis block with (cf_clen + 47) / 8 * 8 >= cf_clen + 40 bytes (ev_analyze lays it out); outside one it is 0, checked here; n checked equal to cf_clen + 40; halts otherwise") @span(return, n) fn ev_cwin(n: u64) -> u64 {
    if cf_code == 0 || n != wadd(cf_clen, 40) { rt_fatal(99); return 0; }
    return cf_code;
}

@trusted("inside a frame cf_jd is the jumpdest map of (cf_clen + 47) / 8 * 8 >= cf_clen bytes (ev_analyze lays it out); outside one it is 0, checked here unless n is 0; n checked equal to cf_clen; halts otherwise") @span(return, n) fn ev_jdwin(n: u64) -> u64 {
    if (cf_jd == 0 && n != 0) || n != cf_clen { rt_fatal(99); return 0; }
    return cf_jd;
}

@trusted("cf_mem has cf_mwords * 32 bytes (ev_mem grows it); off + n checked against it, n == 0 passes; halts otherwise") @span(return, n) fn ev_mwin(off: u64, n: u64) -> u64 {
    if n != 0 && (wadd(off, n) < off || wadd(off, n) > wmul(cf_mwords, 32) || mulhi(cf_mwords, 32) != 0) { rt_fatal(99); return 0; }
    return ev_add(cf_mem, off);
}

@trusted("sx_code[i] holds sx_clen[i] bytes (acct_set_code, sx_halloc); n checked equal to sx_clen[i]; halts otherwise") @span(return, n) @pre(i < SX_MAXA) fn ev_sxcode(i: u64, n: u64) -> u64 {
    if sx_clen[i] != n { rt_fatal(99); return 0; }
    return sx_code[i];
}

@span(return, 32) @pre(i < SX_MAXA) fn ev_addrp(i: u64) -> u64 {
    if sx_addr == 0 || i >= SX_MAXA { rt_fatal(99); return 0; }
    return acct_addr(i);
}

// The JUMPDEST map of ev_an_build's layout: dst (sz bytes, at least
// ev_an_size(n)) holds the 8 + (n + 47) / 8 * 8-byte code copy, then the map,
// of as many bytes again (at least n).
@trusted("dst maps sz bytes (its declared span); halts unless n <= EV_CODEMAX and 8 + (n + 47) / 8 * 8 + n <= sz, so the map at dst + 8 + (n + 47) / 8 * 8 maps n bytes") @span(dst, sz, return, n) fn ev_an_jdp(dst: u64, sz: u64, n: u64) -> u64 {
    if n > EV_CODEMAX || sz < 8 + (n + 47) / 8 * 8 + n { rt_fatal(99); return 0; }
    return dst + 8 + (n + 47) / 8 * 8;
}

@span(return, EV_CHB) fn ev_chb() -> u64 {
    if ev_ch == 0 { rt_fatal(99); return 0; }
    return ev_ch;
}

@trusted("cf_value is ev_vals + 32 * depth, a 32-byte slot of the value table (ev_frame_enter); halts on 0") @span(return, 32) fn ev_valp() -> u64 {
    if cf_value == 0 { rt_fatal(99); return 0; }
    return cf_value;
}

@trusted("ev_r_out is 0 or ev_alloc_nz(ev_r_len) (every assignment pairs them); n checked equal to ev_r_len; halts otherwise") @span(return, n) fn ev_routp(n: u64) -> u64 {
    if n != ev_r_len { rt_fatal(99); return 0; }
    return ev_r_out;
}

@span(return, 32) fn ev_v2p() -> u64 {
    if ev_vals == 0 { rt_fatal(99); return 0; }
    return ev_vals + 32 * (EV_MAXDEPTH + 1);
}

// ---- frame heap ----

@trusted("ev_fh is 0 or the EV_FH-byte frame heap ev_init_mem maps (halts on 0); a = ev_fh + ev_ftop with ev_ftop + m <= EV_FH checked and m >= n") @span(return, n) fn ev_alloc_nz(n: u64) -> u64 {
    if ev_fh == 0 || n > EV_FH {
        rt_fatal(93); return 0;
    }
    let m = (n + 7) / 8 * 8;
    let top = ev_ftop + m;
    if top > EV_FH {
        rt_fatal(93); return 0;
    }
    let a = ev_fh + ev_ftop;
    ev_ftop = top;
    return a;
}

@trusted("passes its n-byte buffer") fn ev_zero(a: u64, n: u64) -> u64 {
    return ex_zero_s(a, n);
}

fn ev_alloc(n: u64) -> u64 {
    if n > EV_FH {
        rt_fatal(93); return 0;      // as ev_alloc_nz
    }
    let a = ev_alloc_nz(n);
    ev_zero(a, (n + 7) / 8 * 8);
    return a;
}

// Copy n bytes; safe for overlap in either direction.
@trusted("passes the caller's n-byte destination and source buffers") fn ev_move(d: u64, s: u64, n: u64) -> u64 {
    return ev_move_s(d, s, n);
}

@span(d, n, s, n) @pre(n <= 8589934592) fn ev_move_s(d: u64, s: u64, n: u64) -> u64 {
    if d == s || n == 0 {
        return 0;
    }
    if d < s || d >= wadd(s, n) {
        let i = 0;
        while i < n fuel 1073741824 {
            if n - i < 8 {
                break;
            }
            store64(d + i, load64(s + i));
            i = i + 8;
        }
        while i < n fuel 8589934592 {
            store8(d + i, load8(s + i));
            i = i + 1;
        }
        return 0;
    }
    let j = n;
    while j >= 8 fuel 1073741824 {
        j = j - 8;
        if j >= n || n - j < 8 {
            break;
        }
        store64(d + j, load64(s + j));
    }
    if j > n {
        return 0;
    }
    while j > 0 fuel 8589934592 {
        j = j - 1;
        if j >= n {
            break;
        }
        store8(d + j, load8(s + j));
    }
    return 0;
}

// ---- stack and gas ----

// The stack slot address of the k-th item from the top: an address only,
// with no trap; callers check cf_sp > k before they read or write it.
@total fn ev_a(k: u64) -> u64 {
    return wadd(cf_stk, wsub(wsub(cf_sp, k), 1) << 5);
}

@trusted("stack push: ev_run checked the stack height against ev_tab, so cf_sp < 1024 and the slot is in the frame's stack") fn ev_push64(v: u64) -> u64 {
    w_set64(cf_stk + 32 * cf_sp, v);
    cf_sp = (cf_sp + 1) & EV_SPM;
    return 0;
}

@trusted("stack push: ev_run checked the stack height against ev_tab, so cf_sp < 1024 and the slot is in the frame's stack") fn ev_pushw(w: u64) -> u64 {
    w_copy(cf_stk + 32 * cf_sp, w);
    cf_sp = (cf_sp + 1) & EV_SPM;
    return 0;
}

@ensures(result <= 1 && cf_gas <= old(cf_gas))
@ensures(cf_gas == old(cf_gas) when result == 0)
@modifies(cf_gas)
fn ev_use(g: u64) -> u64 {
    if cf_gas < g {
        return 0;
    }
    cf_gas = cf_gas - g;
    return 1;
}

fn ev_words(n: u64) -> u64 {
    if n > 18446744073709551584 { rt_fatal(99); return 0; }
    return (n + 31) / 32;
}

fn ev_memcost(w: u64) -> u64 {
    return ev_add(ev_mul(gp(GP_MEMORY), w), ev_mul(w, w) / 512);
}

// Expand memory to cover [off, off + size); charges the expansion. 1 ok, 0 out of gas.
fn ev_mem_u(off_w: u64, size: u64) -> u64 {
    ev_moff = 0;
    if size == 0 {
        return 1;
    }
    if w_fits64(off_w) == 0 {
        return 0;
    }
    let off = w_low64(off_w);
    if off > EV_MEMCAP || size > EV_MEMCAP || off + size > EV_MEMCAP {
        return 0;
    }
    ev_moff = off;
    let w = ev_words(off + size);
    if w <= cf_mwords {
        return 1;
    }
    let c = ev_sub(ev_memcost(w), ev_memcost(cf_mwords));
    if ev_use(c) == 0 {
        return 0;
    }
    let need = w * 32;
    if need > cf_mcap {
        let cap = ev_mul(cf_mcap, 2);
        if cap < need {
            cap = need;
        }
        if cap < 1024 {
            cap = 1024;
        }
        let m = ev_alloc(cap);
        if cf_mwords > 0 {
            ev_move(m, cf_mem, ev_mul(cf_mwords, 32));
        }
        cf_mem = m;
        cf_mcap = cap;
    }
    cf_mwords = w;
    return 1;
}

fn ev_mem(off_w: u64, size_w: u64) -> u64 {
    if w_is_zero(size_w) {
        ev_moff = 0;
        return 1;
    }
    if w_fits64(size_w) == 0 {
        return 0;
    }
    return ev_mem_u(off_w, w_low64(size_w));
}

// size word as u64 (callers ran ev_mem first, so it fits or is zero).
@total fn ev_size(size_w: u64) -> u64 {
    if w_is_zero(size_w) {
        return 0;
    }
    return w_low64(size_w);
}

// dst[0..n) = src[off..off+n) with zero fill past slen; off is a word.
fn ev_copy_pad(dst: u64, src: u64, slen: u64, off_w: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let avail = 0;
    let off = 0;
    if w_fits64(off_w) {
        off = w_low64(off_w);
        if off < slen {
            avail = slen - off;
        }
    }
    if avail > n {
        avail = n;
    }
    if avail > 0 {
        ev_move(dst, wadd(src, off), avail);
    }
    let rest = 0;
    if n > avail {
        rest = n - avail;
    }
    ev_zero(wadd(dst, avail), rest);
    return 0;
}

// The account slot of the address in stack item k (masked to 160 bits).
fn ev_addr_arg(k: u64) -> u64 {
    let t = ev_tw(15);
    w_copy(t, ev_a(k));
    w_st(t, 2, w_ld(t, 2) & 0xffffffff);
    w_st(t, 3, 0);
    let i = sx_slot(t);
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    return i;
}

// revm reads a cold account / slot only when the gas left after pre can pay
// the cold surcharge; otherwise the op fails out of gas without the read
// (load_account / sload / sstore skip_cold_load). Lazy-witness builds
// (tempo.tl tp_miss) depend on it; elsewhere the op fails either way.
fn ev_cold_acct_skip(k: u64, pre: u64) -> u64 {
    if cf_gas < pre {
        return 1;
    }
    let t = ev_tw(12);
    w_copy(t, ev_a(k));
    w_st(t, 2, w_ld(t, 2) & 0xffffffff);
    w_st(t, 3, 0);
    let f = sx_lookup(t);
    if f != 0 && sx_warm[f - 1] == 1 {
        return 0;
    }
    let left = cf_gas;
    if left < pre {
        return 1;
    }
    return left - pre < ev_sub(gp(GP_COLD_ACCOUNT), gp(GP_WARM));
}

@grant(rawstate) fn ev_cold_slot_skip(key: u64, cold: u64) -> u64 {
    if cf_gas < gp(GP_WARM) {
        return 1;
    }
    tp_warming = 1;
    let e = sx_sfind(0, cf_self, key, 0);
    tp_warming = 0;
    if e > SX_MAXS {
        rt_fatal(99); return 0;
    }
    if e != 0 && sx_ef(e - 1, 13) == 1 {
        return 0;
    }
    return ev_sub(cf_gas, gp(GP_WARM)) < cold;
}

// Warm/cold account access cost (EIP-2929), marking it warm.
fn ev_access(i: u64) -> u64 {
    if sx_warm_acct(i) {
        return gp(GP_COLD_ACCOUNT);
    }
    return gp(GP_WARM);
}

@pre(i < SX_MAXA) fn ev_is_precompile(i: u64) -> u64 {
    return ev_is_precompile_w(acct_addr(i));
}

// The same for address word a.
fn ev_is_precompile_w(a: u64) -> u64 {
    if tempo_on() && tp_is_precompile(a) {
        return 1;                    // tempo.tl
    }
    if w_ld(a, 1) != 0 || w_ld(a, 2) != 0 || w_ld(a, 3) != 0 {
        return 0;
    }
    let n = w_ld(a, 0);
    return pc_is_precompile(n, tp_pc_fork(ev_fork));   // tempo.tl: Prague's set before T1C
}

// EIP-7702 delegation designator 0xef0100 ++ address: 1 + the delegate's slot, else 0.
@pre(i < SX_MAXA) fn ev_delegate(i: u64) -> u64 {
    let n = sx_clen[i];
    if ev_fork < FORK_PRAGUE || n != 23 {
        return 0;
    }
    let c = ev_sxcode(i, n);
    if ev_ld8(c, n, 0) != 0xef || ev_ld8(c, n, 1) != 0x01 || ev_ld8(c, n, 2) != 0x00 {
        return 0;
    }
    let t = ev_tw(14);
    w_from_be(t, c, 3, 20);
    return sx_slot(t) + 1;
}

// Balance transfer from -> to (journaled); the caller checked funds.
@unspecced("moves value between heap balance words through sx_set_bal, which no  term names") @pre(from < SX_MAXA && to < SX_MAXA) fn ev_transfer(from: u64, to: u64, v: u64) -> u64 {
    if w_is_zero(v) {
        return 0;
    }
    let t = ev_tw(13);
    w_sub(t, acct_balance(from), v);
    sx_set_bal(from, t);
    w_add(t, acct_balance(to), v);
    sx_set_bal(to, t);
    return 0;
}

@pre(i < SX_MAXA) fn ev_bal_lt(i: u64, v: u64) -> u64 {
    return w_lt(acct_balance(i), v);
}


// ---- frames ----

@pre(b <= 22639) fn ev_save_cf(b: u64) -> u64 {
    ev_save[b] = cf_pc;
    ev_save[b + 1] = cf_gas;
    ev_save[b + 2] = cf_sp;
    ev_save[b + 3] = cf_stk;
    ev_save[b + 4] = cf_mem;
    ev_save[b + 5] = cf_mcap;
    ev_save[b + 6] = cf_mwords;
    ev_save[b + 7] = cf_code;
    ev_save[b + 8] = cf_clen;
    ev_save[b + 9] = cf_jd;
    ev_save[b + 10] = cf_self;
    ev_save[b + 11] = cf_caller;
    ev_save[b + 12] = cf_value;
    ev_save[b + 13] = cf_data;
    ev_save[b + 14] = cf_dlen;
    ev_save[b + 15] = cf_static;
    ev_save[b + 16] = cf_rd;
    ev_save[b + 17] = cf_rdlen;
    ev_save[b + 18] = cf_depth;
    ev_save[b + 19] = cf_oaddr;
    ev_save[b + 20] = cf_olen;
    return 0;
}

@pre(b <= 22639) fn ev_restore_cf(b: u64) -> u64 {
    cf_pc = ev_save[b];
    cf_gas = ev_save[b + 1];
    cf_sp = ev_save[b + 2] & EV_SPM;
    cf_stk = ev_save[b + 3];
    cf_mem = ev_save[b + 4];
    cf_mcap = ev_save[b + 5];
    cf_mwords = ev_save[b + 6];
    cf_code = ev_save[b + 7];
    cf_clen = ev_save[b + 8];
    cf_jd = ev_save[b + 9];
    let self = ev_save[b + 10];
    let caller = ev_save[b + 11];
    if self >= SX_MAXA || caller >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    cf_self = self;
    cf_caller = caller;
    cf_value = ev_save[b + 12];
    cf_data = ev_save[b + 13];
    cf_dlen = ev_save[b + 14];
    cf_static = ev_save[b + 15];
    cf_rd = ev_save[b + 16];
    cf_rdlen = ev_save[b + 17];
    cf_depth = ev_save[b + 18];
    cf_oaddr = ev_save[b + 19];
    cf_olen = ev_save[b + 20];
    return 0;
}

// Runs code as a new frame at depth; returns the status, with gas left in
// ev_r_gas (0 on an exceptional halt) and the output in ev_r_out/ev_r_len
// (on the caller's part of the frame heap). value is copied.
// ev_exec_frame's set-up: saves the caller's frame and starts the new one;
// returns the frame heap mark the frame releases.
@span(code, clen, value, 32) @pre(self < SX_MAXA && caller < SX_MAXA && depth <= 1025) fn ev_frame_enter(code: u64, clen: u64, self: u64, caller: u64, value: u64, data: u64, dlen: u64, stat: u64, gas: Gas, depth: u64) -> u64 {
    let b = depth * EV_NF;
    ev_save_cf(b);
    let vw = ev_vals + 32 * depth;
    w_copy(vw, value);
    let mark = ev_ftop;
    if depth == 0 && ev_tab_ver != ev_add(gas_ver, 1) {
        ev_tab_build();
        ev_tab_ver = ev_add(gas_ver, 1);
    }
    ev_analyze(code, clen);
    if ev_trace == 3 && tr_st_vm == 1 {
        tr_frame_code(code, clen);   // trace.tl: vmTrace's code
    }
    cf_code = ev_an_code;
    cf_clen = clen;
    cf_jd = ev_an_jd;
    cf_stk = ev_add(ev_alloc_nz(EV_STKB), EV_SLO);
    cf_sp = 0;
    cf_mem = 0;
    cf_mcap = 0;
    cf_mwords = 0;
    cf_pc = 0;
    cf_gas = gas;
    cf_self = self;
    cf_caller = caller;
    cf_value = vw;
    cf_data = data;
    cf_dlen = dlen;
    cf_static = stat;
    cf_rd = 0;
    cf_rdlen = 0;
    cf_depth = depth;
    cf_oaddr = 0;
    cf_olen = 0;
    if ap_state != 1 {
        ap_enter(depth);             // aot_prof.tl: TL_EVPROF
    }
    return mark;
}

// ev_exec_frame's end: the frame's status st, gas left and output, then
// the caller's frame back.
@pre(depth <= 1025 && mark <= EV_FH) fn ev_frame_leave(st: EvStatus, mark: u64, clen: u64, gas: Gas, depth: u64) -> EvStatus {
    let b = depth * EV_NF;
    if ev_trace == 3 {
        tr_frame_end(st);            // trace.tl: the frame's last step's gas cost
    }
    let left = cf_gas;
    let oa = cf_oaddr;
    let ol = cf_olen;
    if st == EvStatus.Err {
        if depth == 0 {
            ev_halt_set = 1;
            let cn = ev_add(cf_clen, 40);
            ev_halt_op = ev_ld8(ev_cwin(cn), cn, cf_pc);
            ev_halt_gas = cf_gas;
            ev_halt_sp = cf_sp;
        }
        if tr_on == 1 {
            let h = cf_sp;
            let stk = cf_stk;
            if h > 1024 || stk >= 140737488355328 {
                rt_fatal(99); return EvStatus(0);      // a frame's stack: at most 1024 items, on the frame heap
            }
            let cn2 = ev_add(cf_clen, 40);
            tr_halt(ev_ld8(ev_cwin(cn2), cn2, cf_pc) & 255, cf_gas, h, cf_static, stk, cf_rdlen);   // trace.tl
        }
        left = 0;
        ol = 0;
    }
    if ap_state == 2 {
        ap_leave(depth, cf_code, clen, gas, left);
    }
    ev_ftop = mark;
    let out = ev_alloc_nz(ol);
    ev_move(out, oa, ol);
    ev_restore_cf(b);
    ev_r_gas = left;
    ev_r_out = out;
    ev_r_len = ol;
    return st;
}

@span(code, clen, value, 32) @rec(EV_REC) @pre(r >= 4 && self < SX_MAXA && caller < SX_MAXA && depth <= 1025) fn ev_exec_frame(r: u64, code: u64, clen: u64, self: u64, caller: u64, value: u64, data: u64, dlen: u64, stat: u64, gas: Gas, depth: u64) -> EvStatus {
    let mark = ev_frame_enter(code, clen, self, caller, value, data, dlen, stat, gas, depth);
    let st = ev_run(r - 1);
    return ev_frame_leave(st, mark, clen, gas, depth);
}

// Opcode table for the dispatch loop, rebuilt from gas.tl's op_gas /
// op_valid / op_dyn and ev_in / ev_out at a top-level frame after
// gas_set_fork changed them (gas_ver; ev_in / ev_out never change): static gas
// in bits 0..31, items popped in bits 32..39, the highest stack height the
// op may start at (1024 + in - out, at most 1024) in bits 40..51; EV_TBAD marks opcodes
// that halt exceptionally (undefined, INVALID).
const EV_TBAD = 1126999418470400;   // 1025 << 40: above every valid entry, so t < EV_TBAD bounds t >> 40 by 1024
const EV_M32 = 4294967295;
const EV_SLO = 544;               // stack bytes below cf_stk: DUP16 / SWAP16 operands at height 0 (ev_loop)
const EV_STKB = 66080;            // EV_SLO + 32 * 2048: ev_loop's stack span (heights masked by EV_SPM)
const EV_SPM = 2047;              // ev_loop's height mask: changes no height a frame reaches (at most 1024)
const EV_PCM = 2147483647;        // ev_loop's pc mask: changes no pc a frame reaches (below EV_CODEMAX + 64)
var ev_tab: [u64; 256];
var ev_tab_ver: u64;             // gas_ver + 1 of the tables ev_tab was built from
// ev_loop's fused-pass limit by op: 16 for PUSH0..SWAP16 and JUMPDEST (a
// step fuses at most 16), 17 for JUMP and JUMPI (they run only there), 0 for
// the rest, so the pass condition is one load and one compare
var ev_lim: [u64; 256];

@total fn ev_tab_build() -> u64 {
    let op = 0;
    while op < 256 fuel 256 {
        let t = op_gas[op];
        if op_valid[op] == 0 || op_dyn[op] == DynKind.All || t > EV_M32 {
            t = EV_TBAD;
        } else {
            let ni = ev_in[op];
            let hi = 1024 + ni - ev_out[op];
            if hi > 1024 {
                hi = 1024;           // no frame's stack holds more
            }
            t = t | (ni << 32) | (hi << 40);
        }
        ev_tab[op] = t;
        let lim = 0;
        if (op >= 0x5f && op < 0xa0) || op == 0x5b {
            lim = 16;
        } else if op == 0x56 || op == 0x57 {
            lim = 17;
        }
        ev_lim[op] = lim;
        op = op + 1;
    }
    return 0;
}

// ---- code analysis cache ----
// A frame runs a padded copy of its code: 8 zero bytes before it and at
// least 40 after (so running off the end reads STOP and PUSH reads its
// immediate with load64), followed by the JUMPDEST map (one byte per code
// byte). Code that lives in the state heap is immutable for the life of a
// state (sx_gen), so its analysis is cached by address; other code (init
// code from memory or a transaction) is analysed on the frame heap.
const EV_CHB = 67108864;       // cache region bytes
const EV_CHN = 16384;          // cache table entries (power of two)
@range(140737488355328) var ev_ch: u64;
@range(67108864) var ev_chtop: u64;   // <= EV_CHB
var ev_chgen: u64;
var ev_ch_key: [u64; EV_CHN];
var ev_ch_len: [Len; EV_CHN];
var ev_ch_val: [u64; EV_CHN];
var ev_ch_gen: [u64; EV_CHN];
var ev_an_code: u64;
var ev_an_jd: u64;

// Code loaded from the node's state is content-addressed by its code hash,
// so its analysis is kept across transactions and blocks (tempo.tl's
// tp_miss_acct): an entry is [code length (8 bytes)][ev_an_size(n) bytes as
// ev_an_build lays them out], keyed by the 32-byte hash, and the account's
// code pointer is the padded copy itself, so ev_analyze needs no lookup. A
// full region or table falls back to the per-transaction copy.
const EV_PAC_BYTES = 134217728;
const EV_PAC_KEYB = 1048576;   // 32 bytes per EV_PAC_N entry
const EV_PAC_N = 32768;          // table entries (power of two)
@range(140737488355328) var ev_pac: u64;
var ev_pac_top: u64;
@range(140737488355328) var ev_pac_keys: u64;            // 32 bytes per entry
// One bit per 8-byte word of ev_pac: set at each entry's padded code copy
// (ev_pac_get_s), so ev_pac_hit accepts only real entry starts.
const EV_PAC_ENTB = 2097152;     // EV_PAC_BYTES / 64
@range(140737488355328) var ev_pac_ent: u64;
var ev_pac_val: [u64; EV_PAC_N];
var ev_pac_used: u64;

const EV_CODEMAX = 1073741824;   // longer code would run out of the analysis loops' fuel anyway
// The longest code ev_pac_get_s analyses ahead and keeps: EIP-3860's
// initcode limit (49,152 bytes; deployed code is at most EIP-170's 24,576,
// exec/gas.tl GP_MAX_CODE). Longer code (a genesis allocation) is analysed
// when it runs (ev_analyze), as a miss of the cache is.
const EV_PAC_CODEMAX = 49152;

fn ev_an_size(n: u64) -> u64 {
    if n > EV_CODEMAX { rt_fatal(99); return 0; }
    return 2 * (8 + (n + 47) / 8 * 8);   // the code copy and the JUMPDEST map, ev_loop's cl bytes each
}

// Lays out the analysis of code[0..n) at dst (ev_an_size(n) zeroed bytes);
// sets ev_an_code and ev_an_jd.
//
// The JUMPDEST map also marks fused pairs (ev_run): a PUSH, DUP or SWAP
// whose next op o2 starts inside the code gets 255 - o2 in its byte, so
// ev_run runs o2 in the same step after checking o2's static gas and stack
// bounds itself. A PUSH0..PUSH4 before JUMP or JUMPI keeps its mark only
// when its value is a JUMPDEST, so the fused jump needs no destination
// check. A JUMPDEST's byte stays 1 and the jump checks take only 1 as a
// destination; INVALID (whose mark would be 1) and SELFDESTRUCT (0) are
// never marked.
const EV_FJN = 4096;
var ev_fj: [u64; EV_FJN];          // PUSH positions before a JUMP or JUMPI, checked after the walk

@span(dst, sz, code, n) @pre(n <= EV_CODEMAX) fn ev_an_build(dst: u64, sz: u64, code: u64, n: u64) -> u64 {
    if sz < ev_an_size(n) { rt_fatal(99); return 0; }
    let pc = ev_add(dst, 8);
    let jd = ev_an_jdp(dst, sz, n);
    ev_move(pc, code, n);
    let nj = 0;
    let i = 0;
    let c = 0;                       // steps taken, at most i: bounds the loop for the checker
    while i < n && c < n fuel 1073741824 {
        c = c + 1;
        let op = ev_ld8(code, n, i);
        if op == 0x5b {
            ev_st8(jd, n, i, 1);
            i = i + 1;
        } else if op >= 0x5f && op <= 0x7f {
            let j = i + op - 0x5e;
            if j < n {
                let o2 = ev_ld8(code, n, j);
                if o2 == 0x56 || o2 == 0x57 {
                    if op <= 0x63 {
                        if nj < EV_FJN {
                            ev_fj[nj] = i;
                        }
                        if nj <= EV_FJN {
                            nj = nj + 1;     // past EV_FJN only "too many" matters
                        }
                    }
                } else if o2 < 0xfe {
                    ev_st8(jd, n, i, 255 - o2);
                }
            }
            i = j;
        } else {
            if op >= 0x80 && op <= 0x9f && i + 1 < n {
                let o2 = ev_ld8(code, n, i + 1);
                if o2 < 0xfe {
                    ev_st8(jd, n, i, 255 - o2);
                }
            }
            i = i + 1;
        }
    }
    if nj <= EV_FJN {
        let k = 0;
        while k < nj fuel EV_FJN {
            ev_fuse_jump(code, jd, n, ev_fj[k]);
            k = k + 1;
        }
    } else {
        i = 0;
        c = 0;
        while i < n && c < n fuel 1073741824 {
            c = c + 1;
            let op = ev_ld8(code, n, i);
            if op >= 0x60 && op <= 0x7f {
                if op <= 0x63 && i + op - 0x5e < n {
                    let o2 = ev_ld8(code, n, i + op - 0x5e);
                    if o2 == 0x56 || o2 == 0x57 {
                        ev_fuse_jump(code, jd, n, i);
                    }
                }
                i = i + op - 0x5e;
            } else {
                i = i + 1;
            }
        }
    }
    ev_an_code = pc;
    ev_an_jd = jd;
    return 0;
}

// Marks the PUSH0..PUSH4 at i before a JUMP or JUMPI when its value is a
// JUMPDEST of code[0..n) (jd complete).
@span(code, n, jd, n) @pre(n <= EV_CODEMAX) fn ev_fuse_jump(code: u64, jd: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        return 0;                    // callers pass a PUSH0..PUSH4 inside the code
    }
    let o = ev_ld8(code, n, i);
    if o < 0x5f || o > 0x63 {
        return 0;
    }
    let k = o - 0x5f;
    let d = 0;
    let q = 0;
    while q < k fuel 4 {
        d = (d << 8) | ev_ld8(code, n, i + 1 + q);   // at most 4 bytes: d < 2^32
        q = q + 1;
    }
    if d < n && ev_ld8(jd, n, d) == 1 {
        ev_st8(jd, n, i, 255 - (ev_ld8(code, n, i + 1 + k) & 255));
    }
    return 0;
}

// The padded code copy for code (n bytes) whose code hash is at h32,
// analysed once and kept (see EV_PAC_BYTES); 0 when the cache is full.
// The cache arena, key table and entry bitmap, on first use or at startup
// (node/handler.tl hd_static_init): arena blocks, untouched until a code is kept.
fn ev_pac_init() -> u64 {
    if ev_pac == 0 {
        ev_pac = rt_alloc(EV_PAC_BYTES);
        ev_pac_keys = rt_alloc(EV_PAC_KEYB);
        ev_pac_ent = rt_alloc(EV_PAC_ENTB);
        ev_pac_top = 0;
    }
    return 0;
}

@trusted("ev_pac_init maps the cache arena, key table and entry bitmap; passes them, the caller's 32-byte code hash and its n-byte code (both declared spans)") @span(h32, 32, code, n) fn ev_pac_get(h32: u64, code: u64, n: u64) -> u64 {
    ev_pac_init();
    return ev_pac_get_s(ev_pac, ev_pac_keys, ev_pac_ent, h32, code, n);
}

@span(pac, EV_PAC_BYTES, keys, EV_PAC_KEYB, ent, EV_PAC_ENTB, h32, 32, code, n) fn ev_pac_get_s(pac: u64, keys: u64, ent: u64, h32: u64, code: u64, n: u64) -> u64 {
    let h = load64(h32) & (EV_PAC_N - 1);
    let k = 0;
    while k < 64 fuel 64 {
        let e = (h + k) & (EV_PAC_N - 1);
        let v = ev_pac_val[e];
        if v == 0 {
            if n > EV_PAC_CODEMAX {
                return 0;
            }
            // ev_an_size(n) + 8, written out so its bound follows n
            let sz = 8 + 2 * (8 + (n + 47) / 8 * 8);
            let t = ev_pac_top;
            let u = ev_pac_used;
            if sz > EV_PAC_BYTES || t > EV_PAC_BYTES - sz || u > EV_PAC_N / 2 {
                return 0;
            }
            let w = (t + 16) / 8;        // the copy's word: t is a multiple of 8
            if w / 8 >= EV_PAC_ENTB {
                return 0;
            }
            let at = pac + t;
            ev_pac_top = t + (sz + 7) / 8 * 8;
            ev_zero(at, sz);
            store64(pac + t, n);
            let asz = sz - 8;
            ev_an_build(mem_sl(pac, EV_PAC_BYTES, t + 8, asz), asz, code, n);
            ev_move_s(keys + 32 * e, h32, 32);
            ev_st8(ent, EV_PAC_ENTB, w / 8, ev_ld8(ent, EV_PAC_ENTB, w / 8) | (1 << (w & 7)));
            ev_pac_val[e] = at + 16;
            ev_pac_used = u + 1;
            return at + 16;
        }
        if v <= pac {
            return 0;                    // every stored entry points into pac
        }
        let off = v - pac;
        if off < 16 || off > EV_PAC_BYTES + 8 {
            return 0;
        }
        off = off - 16;
        let ke = 32 * e;
        if load64(keys + ke) == load64(h32) && load64(keys + ke + 8) == load64(h32 + 8) && load64(keys + ke + 16) == load64(h32 + 16) && load64(keys + ke + 24) == load64(h32 + 24) && load64(pac + off) == n {
            return v;
        }
        k = k + 1;
    }
    return 0;
}

// 1 when code is a padded copy in the EV_PAC cache analysed for length n.
// 1 when code is the padded copy of an EV_PAC entry (its bit in ev_pac_ent,
// set only by ev_pac_get_s) analysed for n bytes whose analysis block
// (code - 8, ev_an_size(n) bytes) lies inside the arena.
@trusted("raw loads of ev_pac_ent's bit for word (code - ev_pac) / 8 (< EV_PAC_BYTES / 8, so inside its EV_PAC_ENTB bytes, mapped with ev_pac) and of the length word 16 bytes before code, only for an 8-aligned code inside ev_pac") fn ev_pac_hit(code: u64, n: u64) -> u64 {
    if ev_pac == 0 || ev_pac_ent == 0 || code < ev_pac + 16 || code >= ev_pac + EV_PAC_BYTES || n > EV_CODEMAX {
        return 0;
    }
    let off = code - ev_pac;
    if (off & 7) != 0 || ((load8(ev_pac_ent + off / 64) >> ((off / 8) & 7)) & 1) == 0 || load64(code - 16) != n {
        return 0;
    }
    return off - 8 + ev_an_size(n) <= EV_PAC_BYTES;
}

@span(code, n) fn ev_analyze(code: u64, n: u64) -> u64 {
    if n > EV_CODEMAX {
        rt_fatal(99); return 0;      // its analysis fails the frame-heap allocation anyway
    }
    if ev_pac_hit(code, n) {
        ev_an_code = code;
        ev_an_jd = ev_add(code, (n + 47) / 8 * 8);
        return 0;
    }
    let sz = ev_an_size(n);
    if code >= sx_heap && code < sx_heap + SX_HEAP {
        let gen = ev_add(sx_gen, 1);
        if ev_chgen != gen {
            ev_chgen = gen;
            ev_chtop = 0;
        }
        let h = (wmul(code >> 3, 2654435761) >> 20) & (EV_CHN - 1);
        let k = 0;
        while k < 64 fuel 64 {
            let e = (h + k) & (EV_CHN - 1);
            if ev_ch_gen[e] != gen {
                let top = ev_chtop + sz;
                if top > EV_CHB {
                    break;
                }
                let dst = mem_sl(ev_chb(), EV_CHB, ev_chtop, sz);
                ev_chtop = top;
                ev_zero(dst, sz);
                ev_an_build(dst, sz, code, n);
                ev_ch_gen[e] = gen;
                ev_ch_key[e] = code;
                ev_ch_len[e] = n;
                ev_ch_val[e] = dst;
                return 0;
            }
            if ev_ch_key[e] == code && ev_ch_len[e] == n {
                ev_an_code = ev_add(ev_ch_val[e], 8);
                ev_an_jd = ev_add(ev_an_code, (n + 47) / 8 * 8);
                return 0;
            }
            k = k + 1;
        }
    }
    let a = ev_alloc_nz(sz);
    ev_zero(a, sz);                  // sz is a multiple of 8
    ev_an_build(a, sz, code, n);
    return 0;
}

// The dispatch loop. Static gas and stack bounds come from ev_tab; the
// hottest opcodes run inline here, the rest through ev_step (whose handler
// boundaries stay stable for hooks). Stack item k is at top - 32 (k + 1).
// ev_run hands ev_loop the frame as spans: the padded code copy from its 8
// zero bytes (cb; code byte i at cb + 8 + i) and the JUMPDEST map jd, cl
// bytes each (ev_an_size), and the stack from EV_SLO bytes below cf_stk,
// so DUP16 and SWAP16 operands of any height stay in the span (ev_tab
// rejects an underflow before they are read).
@trusted("dispatch entry: cf_code - 8 and cf_jd have 8 + (cf_clen + 47) / 8 * 8 bytes each (ev_an_size), cf_stk - EV_SLO has EV_STKB (ev_frame_enter)") @rec(EV_REC) @pre(r >= 3) fn ev_run(r: u64) -> EvStatus {
    return ev_loop(r - 1, cf_code - 8, 8 + (cf_clen + 47) / 8 * 8, cf_jd, cf_stk - EV_SLO);
}

// The guards marked "never" cost a compare each and fail on no state the
// frame reaches: pc is at most cf_clen + 32 (after a PUSH32 at the end) and
// cl at least cf_clen + 48; an op other than STOP sits below cf_clen; the
// height is at most 1024. A mask (EV_PCM, EV_SPM) bounds pc and the height
// where a compare would otherwise: it costs one instruction and changes no
// value a frame reaches.
@span(cb, cl, jd, cl, stk, EV_STKB) @rec(EV_REC) @pre(r >= 2 && cl >= 48) fn ev_loop(r: u64, cb: u64, cl: u64, jd: u64, stk: u64) -> EvStatus {
    let code = cb + 8;
    let sbase = stk + EV_SLO;
    let nst = 0;
    while nst < EV_FUEL fuel EV_FUEL {
        nst = nst + 1;
        let pc = cf_pc & EV_PCM;
        if pc + 16 > cl {
            return EvStatus.Err;           // never
        }
        let op = load8(code + pc);
        let t = ev_tab[op];
        if t >= EV_TBAD {
            if ev_trace == 3 {
                tr_step(pc, op);
            }
            return EvStatus.Err;
        }
        let g = t & EV_M32;
        if cf_gas < g {
            if ev_trace == 2 {
                ev_al_step(op);        // alist.tl: the step hook runs before gas
            } else if ev_trace == 3 {
                tr_step(pc, op);
            }
            return EvStatus.Err;
        }
        if ev_trace != 0 {
            ev_trace_step(pc, op);
        }
        cf_gas = wsub(cf_gas, g);
        let sp = cf_sp;
        if sp < ((t >> 32) & 255) || sp > (t >> 40) {
            return EvStatus.Err;
        }
        // A fused PUSH, DUP or SWAP whose next op is itself a PUSH, DUP or
        // SWAP goes round again, so a run of them (PUSH1 PUSH1 SHL, SWAP1
        // DUP2 ...) is one step, each op checked as its pair checks it; nf: the
        // step ended inside (the next step starts at cf_pc). After a
        // JUMPDEST, a jump that lands (its JUMPDEST taken with it), a JUMPI
        // not taken and a folded PUSH1 PUSH1 SHL, the op at the new pc runs
        // in this step too when its own static gas and stack checks pass
        // (o, tn below), up to 16 ops a step. JUMP and JUMPI run only here.
        if ev_lim[op] != 0 {
            let nf = 0;
            let ch = 0;
            while ch < 17 && ch < ev_lim[op & 255] fuel 32 {
                ch = ch + 1;
                let ip = pc & EV_PCM;
                sp = sp & EV_SPM;
                if ip + 48 > cl {
                    return EvStatus.Err;       // never
                }
                let itop = sbase + (sp << 5);
                if op == 0x5b {
                    let pj = ip + 1;
                    cf_pc = pj;
                    let oj = load8(code + ip + 1);
                    let tj = ev_tab[oj];
                    if ch < 16 && ev_trace == 0 && tj < EV_TBAD && cf_gas >= (tj & EV_M32) && sp >= ((tj >> 32) & 255) && sp <= (tj >> 40) {
                        cf_gas = wsub(cf_gas, tj & EV_M32);
                        pc = pj;
                        op = oj;
                        continue;
                    }
                    nf = 1;
                    break;
                }
                if op == 0x56 || op == 0x57 {
                    let dj = itop - 32;
                    if op == 0x57 {
                        cf_sp = wsub(sp, 2) & EV_SPM;
                        let cj1 = itop - 64;
                        if viszero(cj1, 32) {
                            let pn = ip + 1;
                            cf_pc = pn;
                            let sn = wsub(sp, 2);
                            let on = load8(code + ip + 1);
                            let tnn = ev_tab[on];
                            if ch < 16 && ev_trace == 0 && tnn < EV_TBAD && cf_gas >= (tnn & EV_M32) && sn >= ((tnn >> 32) & 255) && sn <= (tnn >> 40) {
                                cf_gas = wsub(cf_gas, tnn & EV_M32);
                                pc = pn;
                                sp = sn;
                                op = on;
                                continue;
                            }
                            nf = 1;
                            break;
                        }
                    } else {
                        cf_sp = wsub(sp, 1) & EV_SPM;
                    }
                    // a bad destination halts with the stack as it was, so the
                    // halt reads as InvalidJump, not a stack underflow
                    if !viszero(dj + 8, 24) {
                        cf_sp = sp;
                        return EvStatus.Err;
                    }
                    let xj1 = load64(dj);
                    if xj1 >= cf_clen || xj1 >= cl || xj1 + 16 > cl {
                        cf_sp = sp;
                        return EvStatus.Err;       // the last two never
                    }
                    if load8(jd + xj1) != 1 {
                        cf_sp = sp;
                        return EvStatus.Err;
                    }
                    let jgj1 = ev_tab[0x5b] & EV_M32;
                    if ev_trace != 0 || cf_gas < jgj1 {
                        cf_pc = xj1;
                        nf = 1;
                        break;
                    }
                    cf_gas = wsub(cf_gas, jgj1);    // the JUMPDEST landed on, as its own step would
                    let px = xj1 + 1;
                    cf_pc = px;
                    let sx = cf_sp;
                    let ox = load8(code + xj1 + 1);
                    let tx = ev_tab[ox];
                    if ch < 16 && ev_trace == 0 && tx < EV_TBAD && cf_gas >= (tx & EV_M32) && sx >= ((tx >> 32) & 255) && sx <= (tx >> 40) {
                        cf_gas = wsub(cf_gas, tx & EV_M32);
                        pc = px;
                        sp = sx;
                        op = ox;
                        continue;
                    }
                    nf = 1;
                    break;
                }
                if op >= 0x80 && op < 0xa0 {
                    // DUP1..DUP16 and SWAP1..SWAP16, fused with the next op like a
                    // PUSH (below); the fused op runs in the next pass
                    let sd = sp;
                    if op < 0x90 {
                        let sdu = itop - ((op - 0x7f) << 5);
                        store64(itop, load64(sdu));
                        store64(itop + 8, load64(sdu + 8));
                        store64(itop + 16, load64(sdu + 16));
                        store64(itop + 24, load64(sdu + 24));
                        sd = sp + 1;
                        cf_sp = sd;
                    } else {
                        let wa = itop - 32;
                        let wb = itop - ((op - 0x8e) << 5);
                        let x0 = load64(wa);
                        let x1 = load64(wa + 8);
                        let x2 = load64(wa + 16);
                        let x3 = load64(wa + 24);
                        store64(wa, load64(wb));
                        store64(wa + 8, load64(wb + 8));
                        store64(wa + 16, load64(wb + 16));
                        store64(wa + 24, load64(wb + 24));
                        store64(wb, x0);
                        store64(wb + 8, x1);
                        store64(wb + 16, x2);
                        store64(wb + 24, x3);
                    }
                    cf_pc = ip + 1;
                    let fd = load8(jd + ip);
                    if fd == 0 || ev_trace != 0 {
                        nf = 1;
                        break;
                    }
                    let td2 = ev_tab[255 - fd];
                    if td2 >= EV_TBAD || cf_gas < (td2 & EV_M32) || sd < ((td2 >> 32) & 255) || sd > (td2 >> 40) {
                        nf = 1;
                        break;
                    }
                    cf_gas = wsub(cf_gas, td2 & EV_M32);
                    op = 255 - fd;
                    pc = ip + 1;
                    sp = sd;
                    continue;
                }
                // PUSH0..PUSH32, fused with the next op o2 when the analysis
                // marked it (ev_an_build) and o2's own static checks pass here;
                // otherwise o2 runs as its own step. Tracing sees every step.
                if op < 0x5f || op >= 0x80 {
                    return EvStatus.Err;       // never: the loop runs only these ops
                }
                let nb = op - 0x5f;
                let p2 = ip + 1 + nb;
                let fp = load8(jd + ip);
                let fused = 0;
                if fp == 255 - 0x60 && nb == 1 && load8(code + ip + 4) == 0x1b && ev_trace == 0 {
                    // PUSH1 a PUSH1 b SHL: pushes a << b when both ops'
                    // static checks pass, then the op after it runs in this
                    // step when its own checks pass
                    let ts2 = ev_tab[0x60];
                    let ts3 = ev_tab[0x1b];
                    let gf = (ts2 & EV_M32) + (ts3 & EV_M32);
                    if cf_gas >= gf && sp + 1 <= (ts2 >> 40) && sp + 2 >= ((ts3 >> 32) & 255) && sp + 2 <= (ts3 >> 40) {
                        cf_gas = wsub(cf_gas, gf);
                        let sa = load8(code + ip + 1);
                        let sb = load8(code + ip + 3);
                        store64(itop, 0);
                        store64(itop + 8, 0);
                        store64(itop + 16, 0);
                        store64(itop + 24, 0);
                        let ks = sb & 63;
                        store64(itop + 8 * (sb >> 6), sa << ks);
                        if ks != 0 && sb < 192 {
                            store64(itop + 8 * (sb >> 6) + 8, sa >> (64 - ks));
                        }
                        let ss = sp + 1;
                        let ps5 = ip + 5;
                        cf_sp = ss;
                        cf_pc = ps5;
                        let o5 = load8(code + ip + 5);
                        let t5 = ev_tab[o5];
                        if ch < 16 && ev_trace == 0 && t5 < EV_TBAD && cf_gas >= (t5 & EV_M32) && ss >= ((t5 >> 32) & 255) && ss <= (t5 >> 40) {
                            cf_gas = wsub(cf_gas, t5 & EV_M32);
                            pc = ps5;
                            sp = ss;
                            op = o5;
                            continue;
                        }
                        nf = 1;
                        break;
                    }
                }
                if fp != 0 && ev_trace == 0 {
                    let o2 = 255 - fp;
                    let tf2 = ev_tab[o2];
                    let s2 = sp + 1;
                    if tf2 < EV_TBAD && cf_gas >= (tf2 & EV_M32) && s2 >= ((tf2 >> 32) & 255) && s2 <= (tf2 >> 40) {
                        cf_gas = wsub(cf_gas, tf2 & EV_M32);
                        if o2 == 0x56 || o2 == 0x57 {
                            // the destination sp a JUMPDEST (ev_an_build: only
                            // PUSH0..PUSH4 keep the mark); the pushed word sp
                            // popped at once, so it sp not stored
                            let xj2 = 0;
                            if nb == 1 {
                                xj2 = load8(code + ip + 1);
                            } else if nb == 2 {
                                xj2 = (load8(code + ip + 1) << 8) | load8(code + ip + 2);
                            } else if nb > 2 && nb <= 8 {
                                xj2 = w_bswap(load64(code + ip + 1)) >> (64 - 8 * nb);
                            }
                            if o2 == 0x57 {
                                cf_sp = wsub(sp, 1) & EV_SPM;
                                let cj2 = itop - 32;
                                if viszero(cj2, 32) {
                                    // not taken (code sp padded with STOP)
                                    let pq = p2 + 1;
                                    cf_pc = pq;
                                    let sq = wsub(sp, 1);
                                    let oq = load8(code + ip + 2 + nb);
                                    let tq = ev_tab[oq];
                                    if ch < 16 && ev_trace == 0 && tq < EV_TBAD && cf_gas >= (tq & EV_M32) && sq >= ((tq >> 32) & 255) && sq <= (tq >> 40) {
                                        cf_gas = wsub(cf_gas, tq & EV_M32);
                                        pc = pq;
                                        sp = sq;
                                        op = oq;
                                        continue;
                                    }
                                    nf = 1;
                                    break;
                                }
                            }
                            let jgj2 = ev_tab[0x5b] & EV_M32;
                            if cf_gas < jgj2 {
                                cf_pc = xj2;
                                nf = 1;
                                break;
                            }
                            if xj2 >= cl || xj2 + 16 > cl {
                                return EvStatus.Err;       // never
                            }
                            cf_gas = wsub(cf_gas, jgj2);    // the JUMPDEST landed on, as its own step would
                            let py = xj2 + 1;
                            cf_pc = py;
                            let sy = cf_sp;
                            let oy = load8(code + xj2 + 1);
                            let ty = ev_tab[oy];
                            if ch < 16 && ev_trace == 0 && ty < EV_TBAD && cf_gas >= (ty & EV_M32) && sy >= ((ty >> 32) & 255) && sy <= (ty >> 40) {
                                cf_gas = wsub(cf_gas, ty & EV_M32);
                                pc = py;
                                sp = sy;
                                op = oy;
                                continue;
                            }
                            nf = 1;
                            break;
                        }
                        fused = 1;
                    }
                }
                if nb == 0 {
                    store64(itop, 0);
                    store64(itop + 8, 0);
                    store64(itop + 16, 0);
                    store64(itop + 24, 0);
                } else if nb == 1 {
                    store64(itop, load8(code + ip + 1));
                    store64(itop + 8, 0);
                    store64(itop + 16, 0);
                    store64(itop + 24, 0);
                } else if nb <= 8 {
                    // the immediate's bytes are the top nb of the 8 after the op
                    store64(itop, w_bswap(load64(code + ip + 1)) >> (64 - 8 * nb));
                    store64(itop + 8, 0);
                    store64(itop + 16, 0);
                    store64(itop + 24, 0);
                } else {
                    w_push_be(itop, code + p2, nb);
                }
                cf_sp = sp + 1;
                cf_pc = p2;
                if fused == 0 {
                    nf = 1;
                    break;
                }
                op = 255 - fp;
                pc = p2;
                sp = sp + 1;
            }
            if nf == 1 {
                continue;
            }
            sp = sp & EV_SPM;
            if pc >= cl {
                return EvStatus.Err;           // never
            }
        }
        let top = sbase + (sp << 5);
        if op >= 0x60 {
            if op < 0x80 {
                // PUSH1..PUSH32: the immediate ends at e (code is padded)
                if pc + 48 > cl {
                    return EvStatus.Err;       // never
                }
                let nq = op - 0x5f;
                let e = code + pc + 1 + nq;
                if nq == 1 {
                    store64(top, load8(code + pc + 1));
                    store64(top + 8, 0);
                    store64(top + 16, 0);
                    store64(top + 24, 0);
                } else if nq <= 8 {
                    store64(top, w_bswap(load64(code + pc + 1)) >> (64 - 8 * nq));
                    store64(top + 8, 0);
                    store64(top + 16, 0);
                    store64(top + 24, 0);
                } else {
                    w_push_be(top, e, nq);
                }
                cf_sp = sp + 1;
                cf_pc = pc + 1 + nq;
                continue;
            }
            if op < 0x90 {
                let sdo = top - ((op - 0x7f) << 5);
                store64(top, load64(sdo));
                store64(top + 8, load64(sdo + 8));
                store64(top + 16, load64(sdo + 16));
                store64(top + 24, load64(sdo + 24));
                cf_sp = sp + 1;
                cf_pc = pc + 1;
                continue;
            }
            if op < 0xa0 {
                let oa = top - 32;
                let ob = top - ((op - 0x8e) << 5);
                let y0 = load64(oa);
                let y1 = load64(oa + 8);
                let y2 = load64(oa + 16);
                let y3 = load64(oa + 24);
                store64(oa, load64(ob));
                store64(oa + 8, load64(ob + 8));
                store64(oa + 16, load64(ob + 16));
                store64(oa + 24, load64(ob + 24));
                store64(ob, y0);
                store64(ob + 8, y1);
                store64(ob + 16, y2);
                store64(ob + 24, y3);
                cf_pc = pc + 1;
                continue;
            }
        } else if op >= 0x50 {
            if op == 0x5b {
                cf_pc = pc + 1;
                continue;
            }
            if op == 0x50 {
                cf_sp = wsub(sp, 1) & EV_SPM;
                cf_pc = pc + 1;
                continue;
            }
            if op == 0x51 || op == 0x52 {
                // in-bounds MLOAD / MSTORE: no expansion, no dynamic gas
                let om = top - 32;
                let mm = wmul(cf_mwords, 32);
                if viszero(om + 8, 24) && mm >= 32 && load64(om) <= mm - 32 {
                    let pm = wadd(cf_mem, load64(om));
                    if op == 0x51 {
                        w_load_be32(om, pm);
                        cf_pc = pc + 1;
                        continue;
                    }
                    w_store_be32(pm, top - 64);
                    cf_sp = wsub(sp, 2) & EV_SPM;
                    cf_pc = pc + 1;
                    continue;
                }
            }
            if op == 0x5f {
                store64(top, 0);
                store64(top + 8, 0);
                store64(top + 16, 0);
                store64(top + 24, 0);
                cf_sp = sp + 1;
                cf_pc = pc + 1;
                continue;
            }
        } else if op < 0x20 {
            let a = top - 32;
            let b = top - 64;
            if op == 0x01 {
                let a0 = load64(a);
                let a1 = load64(a + 8);
                let a2 = load64(a + 16);
                let b0 = load64(b);
                let b1 = load64(b + 8);
                let b2 = load64(b + 16);
                let r0 = wadd(a0, b0);
                let c = r0 < a0;
                let s1 = wadd(a1, b1);
                let r1 = wadd(s1, c);
                c = (s1 < a1) | (r1 < s1);
                let s3 = wadd(a2, b2);
                let r2 = wadd(s3, c);
                c = (s3 < a2) | (r2 < s3);
                store64(b + 24, wadd(wadd(load64(a + 24), load64(b + 24)), c));
                store64(b, r0);
                store64(b + 8, r1);
                store64(b + 16, r2);
                cf_sp = wsub(sp, 1) & EV_SPM;
                cf_pc = pc + 1;
                continue;
            }
            if op == 0x03 {
                w_sub(b, a, b);
                cf_sp = wsub(sp, 1) & EV_SPM;
                cf_pc = pc + 1;
                continue;
            }
            if op == 0x02 {
                w_mul(b, a, b);
                cf_sp = wsub(sp, 1) & EV_SPM;
                cf_pc = pc + 1;
                continue;
            }
            let q = pc + 1;
            if op >= 0x10 && op <= 0x14 {
                let vc = 0;
                if op == 0x14 {
                    vc = veq(a, b, 32);
                } else if op == 0x10 {
                    vc = w_lt(a, b);
                } else if op == 0x11 {
                    vc = w_lt(b, a);
                } else if op == 0x12 {
                    vc = w_slt(a, b);
                } else {
                    vc = w_slt(b, a);
                }
                if q < cl && load8(jd + q) == 168 && ev_fcj(cb, cl, jd, q, vc, wsub(sp, 1)) == 1 {
                    continue;
                }
                store64(b, vc);
                store64(b + 8, 0);
                store64(b + 16, 0);
                store64(b + 24, 0);
                cf_sp = wsub(sp, 1) & EV_SPM;
                cf_pc = q;
                continue;
            }
            if op == 0x15 {
                let vz = viszero(a, 32);
                if q < cl && load8(jd + q) == 168 && ev_fcj(cb, cl, jd, q, vz, sp) == 1 {
                    continue;
                }
                store64(a, vz);
                store64(a + 8, 0);
                store64(a + 16, 0);
                store64(a + 24, 0);
                cf_pc = q;
                continue;
            }
            if op >= 0x16 && op <= 0x18 {
                if op <= 0x17 && q < cl && load8(jd + q) == 168 {
                    // AND or OR straight into a fused PUSH + JUMPI: only
                    // whether the result is zero matters
                    let vl = 0;
                    if op == 0x16 {
                        vl = ((load64(a) & load64(b)) | (load64(a + 8) & load64(b + 8))
                            | (load64(a + 16) & load64(b + 16)) | (load64(a + 24) & load64(b + 24))) != 0;
                    } else {
                        vl = (load64(a) | load64(b) | load64(a + 8) | load64(b + 8)
                            | load64(a + 16) | load64(b + 16) | load64(a + 24) | load64(b + 24)) != 0;
                    }
                    if ev_fcj(cb, cl, jd, q, vl, wsub(sp, 1)) == 1 {
                        continue;
                    }
                }
                if op == 0x16 {
                    store64(b, load64(a) & load64(b));
                    store64(b + 8, load64(a + 8) & load64(b + 8));
                    store64(b + 16, load64(a + 16) & load64(b + 16));
                    store64(b + 24, load64(a + 24) & load64(b + 24));
                } else if op == 0x17 {
                    store64(b, load64(a) | load64(b));
                    store64(b + 8, load64(a + 8) | load64(b + 8));
                    store64(b + 16, load64(a + 16) | load64(b + 16));
                    store64(b + 24, load64(a + 24) | load64(b + 24));
                } else {
                    store64(b, load64(a) ^ load64(b));
                    store64(b + 8, load64(a + 8) ^ load64(b + 8));
                    store64(b + 16, load64(a + 16) ^ load64(b + 16));
                    store64(b + 24, load64(a + 24) ^ load64(b + 24));
                }
                cf_sp = wsub(sp, 1) & EV_SPM;
                cf_pc = q;
                continue;
            }
        }
        let rs = EvStatus(ev_step(r - 1, op, stk));
        if rs != EvStatus.Cont {
            if rs == EvStatus.Err {
                cf_pc = pc;          // ev_step's handlers step pc first: a halt names its own op
            }
            return rs;
        }
    }
    return EvStatus.Err;
}


// A comparison, ISZERO, AND or OR at q - 1 whose result v (for AND and OR,
// whether it is nonzero) goes straight into a
// fused PUSH0..PUSH4 + JUMPI at q (ev_an_build marked it 255 - 0x57: the
// destination is a JUMPDEST): runs the PUSH and the JUMPI in the same step
// without storing v, with sp the stack height after the comparison. Both
// ops' static gas is taken only when there is enough for both, and the
// JUMPDEST landed on as in the PUSH + JUMPI pair; otherwise returns 0 and
// the comparison stores v and the PUSH runs as its own step.
@span(cb, cl, jd, cl) fn ev_fcj(cb: u64, cl: u64, jd: u64, q: u64, v: u64, sp: u64) -> u64 {
    if q >= cl || q + 24 > cl {
        return 0;                    // never: q is the op after a comparison in the code
    }
    if load8(jd + q) != 168 || ev_trace != 0 {
        return 0;
    }
    let o1 = load8(cb + 8 + q);
    if o1 < 0x5f || o1 > 0x63 {
        return 0;                    // a DUP or SWAP before the JUMPI
    }
    let g = (ev_tab[o1] & EV_M32) + (ev_tab[0x57] & EV_M32);
    let gas = cf_gas;
    if gas < g || sp > (ev_tab[o1] >> 40) {
        return 0;
    }
    cf_gas = gas - g;
    let n = o1 - 0x5f;
    cf_sp = wsub(sp, 1) & EV_SPM;
    if v == 0 {
        cf_pc = q + n + 2;
        return 1;
    }
    let x = 0;
    if n > 0 {
        x = w_bswap(load64(cb + 8 + q + 1)) >> (64 - 8 * n);   // the n immediate bytes, big-endian
    }
    let gj = ev_tab[0x5b] & EV_M32;
    let gas2 = cf_gas;
    if gas2 >= gj {
        cf_gas = gas2 - gj;          // the JUMPDEST landed on, as its own step would
        cf_pc = x + 1;
    } else {
        cf_pc = x;
    }
    return 1;
}

// ev_trace 1: one "depth pc op gas sp" line per step (debug drivers); 2:
// alist.tl's access-list step; 3: the tracer's struct log step (trace.tl
// tr_step).
fn ev_trace_step(pc: u64, op: u64) -> u64 {
    if ev_trace == 4 {
        return 0;                    // fusion off, no output (drivers/evm_fuse.tl)
    }
    if ev_trace == 2 {
        return ev_al_step(op);       // alist.tl
    }
    if ev_trace == 3 {
        return tr_step(pc, op);
    }
    put_num(cf_depth);
    put(' ');
    put_num(pc);
    put(' ');
    put_num(op);
    put(' ');
    put_num(cf_gas);
    put(' ');
    put_num(cf_sp);
    put('\n');
    return 0;
}

// The free stack slot (the next push's).
@trusted("stack slot address at cf_sp: ev_run checked the stack height against ev_tab, so cf_sp < 1024") fn ev_slot() -> u64 {
    return cf_stk + 32 * cf_sp;
}

// PUSH1..PUSH32, DUP and SWAP when ev_run hands them to ev_step.
@pre(op >= 0x60 && op <= 0x9f) fn ev_op_stack(op: u64) -> EvStatus {
    if op >= 0x60 && op <= 0x7f {
        let n = op - 0x5f;
        let d = ev_slot();
        let s = ev_add(cf_pc, 1);
        let cl = cf_clen;
        if ev_add(s, n) <= cl {
            w_from_be(d, cf_code, s, n);
        } else {
            ev_zero(ev_buf, 32);
            if s < cl {
                ev_move(ev_buf, ev_add(cf_code, s), cl - s);
            }
            w_from_be(d, ev_buf, 0, n);
        }
        cf_sp = ev_add(cf_sp, 1) & EV_SPM;
        ev_pc_add(1 + n);
        return EvStatus.Cont;
    }
    if op >= 0x80 && op <= 0x8f {
        ev_pushw(ev_a(op - 0x80));
        ev_pc_add(1);
        return EvStatus.Cont;
    }
    if op >= 0x90 && op <= 0x9f {
        let t = ev_tw(0);
        let x = ev_a(op - 0x8f);
        w_copy(t, ev_a(0));
        w_copy(ev_a(0), x);
        w_copy(x, t);
        ev_pc_add(1);
        return EvStatus.Cont;
    }
    return EvStatus.Err;
}

// LOG0..LOG4, RETURN and REVERT.
fn ev_op_logret(op: u64) -> EvStatus {
    if op >= 0xa0 && op <= 0xa4 {
        if cf_static {
            return EvStatus.Err;
        }
        if ev_mem(ev_a(0), ev_a(1)) == 0 {
            return EvStatus.Err;
        }
        let n = ev_size(ev_a(1));
        if ev_use(ev_mul(gp(GP_LOG_DATA), n)) == 0 {
            return EvStatus.Err;
        }
        let la = ev_addrp(cf_self);
        lg_add(la, op - 0xa0, ev_mwin(ev_moff, n), n);
        ev_logs = ev_add(ev_logs, 1);
        ev_pop(op - 0xa0 + 2);
        ev_pc_add(1);
        return EvStatus.Cont;
    }
    if op == 0xf3 || op == 0xfd {
        if ev_mem(ev_a(0), ev_a(1)) == 0 {
            return EvStatus.Err;
        }
        cf_olen = ev_size(ev_a(1));
        cf_oaddr = ev_add(cf_mem, ev_moff);
        ev_pop(2);
        if op == 0xf3 {
            return EvStatus.Ok;
        }
        return EvStatus.Revert;
    }
    return EvStatus.Err;
}

// stk: ev_loop's stack span (cf_stk - EV_SLO), whose heights ev_loop checked
// against ev_tab before the call.
@span(stk, EV_STKB) @rec(EV_REC) @pre(r >= 1) fn ev_step(r: u64, op: u64, stk: u64) -> u64 {
    if op < 0x20 {
        return ev_arith(op, stk);
    }
    if op >= 0x60 && op <= 0x9f {
        return ev_op_stack(op);
    }
    if op < 0x50 {
        return ev_env_op(op);
    }
    if op < 0x60 {
        return ev_flow(op, stk);
    }
    if (op >= 0xa0 && op <= 0xa4) || op == 0xf3 || op == 0xfd {
        return ev_op_logret(op);
    }
    if op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xfa {
        return ev_call(r - 1, op);
    }
    if op == 0xf0 || op == 0xf5 {
        return ev_create(r - 1, op);
    }
    if op == 0xff {
        return ev_selfdestruct();
    }
    if op == 0xef {
        return tp_op_ef();           // tempo.tl (op_valid only T14+)
    }
    return EvStatus.Err;
}

// The operands are ev_a(0), ev_a(1) and ev_a(2) as slots of the span stk
// (cf_stk = stk + EV_SLO): ev_a(k) = stk + EV_SLO - 32 * (k + 1) + 32 * cf_sp,
// inside the span since cf_sp < 2048 and 32 * (k + 1) <= EV_SLO.
@span(stk, EV_STKB) fn ev_arith(op: u64, stk: u64) -> EvStatus {
    ev_pc_add(1);
    if op == 0x00 {
        cf_olen = 0;
        return EvStatus.Ok;
    }
    let a = stk + (EV_SLO - 32) + (cf_sp << 5);
    if op == 0x15 {
        w_set64(a, w_is_zero(a));
        return EvStatus.Cont;
    }
    if op == 0x19 {
        w_not(a, a);
        return EvStatus.Cont;
    }
    if op == 0x1e {
        w_clz(a, a);
        return EvStatus.Cont;
    }
    let b = stk + (EV_SLO - 64) + (cf_sp << 5);
    if op == 0x08 || op == 0x09 {
        let n = stk + (EV_SLO - 96) + (cf_sp << 5);
        if op == 0x08 {
            w_addmod_s(w_s(), n, a, b, n);
        } else {
            w_mulmod_s(w_s(), n, a, b, n);
        }
        ev_pop(2);
        return EvStatus.Cont;
    }
    if op == 0x01 {
        w_add(b, a, b);
    } else if op == 0x02 {
        w_mul(b, a, b);
    } else if op == 0x03 {
        w_sub(b, a, b);
    } else if op == 0x04 {
        w_div(b, a, b);
    } else if op == 0x05 {
        w_sdiv_s(w_s(), b, a, b);
    } else if op == 0x06 {
        w_mod(b, a, b);
    } else if op == 0x07 {
        w_smod_s(w_s(), b, a, b);
    } else if op == 0x0a {
        if ev_use(ev_mul(gp(GP_EXP_BYTE), w_bytelen(b))) == 0 {
            return EvStatus.Err;
        }
        w_exp_s(w_s(), b, a, b);
    } else if op == 0x0b {
        w_signext(b, a, b);
    } else if op == 0x10 {
        w_set64(b, w_lt(a, b));
    } else if op == 0x11 {
        w_set64(b, w_gt(a, b));
    } else if op == 0x12 {
        w_set64(b, w_slt(a, b));
    } else if op == 0x13 {
        w_set64(b, w_sgt(a, b));
    } else if op == 0x14 {
        w_set64(b, w_eq(a, b));
    } else if op == 0x16 {
        w_and(b, a, b);
    } else if op == 0x17 {
        w_or(b, a, b);
    } else if op == 0x18 {
        w_xor(b, a, b);
    } else if op == 0x1a {
        w_byte(b, a, b);
    } else if op == 0x1b {
        w_shl(b, a, b);
    } else if op == 0x1c {
        w_shr(b, a, b);
    } else if op == 0x1d {
        w_sar(b, a, b);
    } else {
        return EvStatus.Err;
    }
    ev_pop(1);
    return EvStatus.Cont;
}

// CALLDATACOPY / CODECOPY / RETURNDATACOPY / MCOPY style: dst word, n bytes.
fn ev_copy_cost(dst_w: u64, size_w: u64) -> u64 {
    if ev_mem(dst_w, size_w) == 0 {
        return 0;
    }
    let n = ev_size(size_w);
    return ev_use(ev_mul(gp(GP_COPY), ev_words(n)));
}

@total fn ev_if_blockhash(d: u64, n: u64) -> u64 {
    return tempo_blockhash(d, n);
}

// keccak256 of the decimal digits of n (state tests' BLOCKHASH).
fn ev_blockhash(d: u64, n: u64) -> u64 {
    if ev_bh != 0 {
        w_from_be(d, ev_bh, 32 * (n % 256), 32);
        return 0;                    // blocktest.tl: the chain's own hashes
    }
    if ev_if_blockhash(d, n) == 1 {
        return 0;                    // seam: the build's block hash source (zone EVM: EIP-2935 / State)
    }
    // the digits, last first, end at ev_buf + 64 (at most 20 of them);
    // k counts them, assigned after the break so the head's k <= 32 holds
    let k = 1;
    let v = n;
    while k < 32 fuel 32 {
        ev_st8(ev_bufp(), 256, 64 - k, '0' + v % 10);
        v = v / 10;
        if v == 0 {
            break;
        }
        k = k + 1;
    }
    w_keccak(d, ev_buf, 64 - k, k);
    return 0;
}

fn ev_env_op(op: u64) -> u64 {
    ev_pc_add(1);
    if op == 0x20 {
        if ev_mem(ev_a(0), ev_a(1)) == 0 {
            return EvStatus.Err;
        }
        let n = ev_size(ev_a(1));
        if ev_use(ev_mul(gp(GP_KECCAK_WORD), ev_words(n))) == 0 {
            return EvStatus.Err;
        }
        w_keccak(ev_a(1), cf_mem, ev_moff, n);
        ev_pop(1);
        return EvStatus.Cont;
    }
    if op == 0x30 {
        return ev_pushw(acct_addr(cf_self)) + EvStatus.Cont;
    }
    if op == 0x31 || op == 0x3b || op == 0x3f {
        if ev_cold_acct_skip(0, gp(GP_WARM)) {
            return EvStatus.Err;
        }
        let i = ev_addr_arg(0);
        if op == 0x3b {
            tp_code_load(i);         // tempo.tl: code missing from a lazy witness
        }
        if ev_use(ev_access(i)) == 0 {
            return EvStatus.Err;
        }
        let d = ev_a(0);
        if op == 0x31 {
            w_copy(d, acct_balance(i));
        } else if op == 0x3b {
            w_set64(d, sx_clen[i]);
        } else {
            if sx_live[i] == 0 || sx_empty(i) {
                w_zero(d);
            } else if tp_code_hash(i, d) == 0 {
                w_keccak(d, sx_code[i], 0, sx_clen[i]);
            }
        }
        return EvStatus.Cont;
    }
    if op == 0x32 {
        return ev_pushw(acct_addr(ev_origin)) + EvStatus.Cont;
    }
    if op == 0x33 {
        return ev_pushw(acct_addr(cf_caller)) + EvStatus.Cont;
    }
    if op == 0x34 {
        return ev_pushw(cf_value) + EvStatus.Cont;
    }
    if op == 0x35 {
        ev_copy_pad(ev_buf, cf_data, cf_dlen, ev_a(0), 32);
        w_from_be(ev_a(0), ev_buf, 0, 32);
        return EvStatus.Cont;
    }
    if op == 0x36 {
        return ev_push64(cf_dlen) + EvStatus.Cont;
    }
    if op == 0x37 || op == 0x39 {
        if ev_copy_cost(ev_a(0), ev_a(2)) == 0 {
            return EvStatus.Err;
        }
        let n = ev_size(ev_a(2));
        if op == 0x37 {
            ev_copy_pad(ev_add(cf_mem, ev_moff), cf_data, cf_dlen, ev_a(1), n);
        } else {
            ev_copy_pad(ev_add(cf_mem, ev_moff), cf_code, cf_clen, ev_a(1), n);
        }
        ev_pop(3);
        return EvStatus.Cont;
    }
    if op == 0x38 {
        return ev_push64(cf_clen) + EvStatus.Cont;
    }
    if op == 0x3a {
        return ev_pushw(ev_price) + EvStatus.Cont;
    }
    if op == 0x3c {
        if ev_copy_cost(ev_a(1), ev_a(3)) == 0 {
            return EvStatus.Err;
        }
        if ev_cold_acct_skip(0, gp(GP_WARM)) {
            return EvStatus.Err;
        }
        let i = ev_addr_arg(0);
        tp_code_load(i);
        if ev_use(ev_access(i)) == 0 {
            return EvStatus.Err;
        }
        let n = ev_size(ev_a(3));
        ev_copy_pad(ev_add(cf_mem, ev_moff), sx_code[i], sx_clen[i], ev_a(2), n);
        ev_pop(4);
        return EvStatus.Cont;
    }
    if op == 0x3d {
        return ev_push64(cf_rdlen) + EvStatus.Cont;
    }
    if op == 0x3e {
        let o = ev_a(1);
        let s = ev_a(2);
        if w_fits64(o) == 0 || w_fits64(s) == 0 {
            return EvStatus.Err;
        }
        let off = w_low64(o);
        let n = w_low64(s);
        if off > cf_rdlen || n > cf_rdlen - off {
            return EvStatus.Err;
        }
        if ev_copy_cost(ev_a(0), s) == 0 {
            return EvStatus.Err;
        }
        if n > 0 {
            ev_move(ev_add(cf_mem, ev_moff), ev_add(cf_rd, off), n);
        }
        ev_pop(3);
        return EvStatus.Cont;
    }
    if op == 0x40 {
        let d = ev_a(0);
        let num = w_low64(ev_env + 32 * ENV_NUMBER);
        if w_fits64(d) == 0 {
            w_zero(d);
            return EvStatus.Cont;
        }
        let n = w_low64(d);
        if n < num && num - n <= 256 {
            ev_blockhash(d, n);
        } else {
            w_zero(d);
        }
        return EvStatus.Cont;
    }
    if op == 0x41 {
        return ev_pushw(ev_env + 32 * ENV_COINBASE) + EvStatus.Cont;
    }
    if op == 0x42 {
        return ev_pushw(ev_env + 32 * ENV_TIMESTAMP) + EvStatus.Cont;
    }
    if op == 0x43 {
        return ev_pushw(ev_env + 32 * ENV_NUMBER) + EvStatus.Cont;
    }
    if op == 0x44 {
        return ev_pushw(ev_env + 32 * ENV_PREVRANDAO) + EvStatus.Cont;
    }
    if op == 0x45 {
        return ev_pushw(ev_env + 32 * ENV_GASLIMIT) + EvStatus.Cont;
    }
    if op == 0x46 {
        return ev_pushw(ev_env + 32 * ENV_CHAINID) + EvStatus.Cont;
    }
    if op == 0x47 {
        return ev_pushw(acct_balance(cf_self)) + EvStatus.Cont;
    }
    if op == 0x48 {
        return ev_pushw(ev_env + 32 * ENV_BASEFEE) + EvStatus.Cont;
    }
    if op == 0x49 {
        let d = ev_a(0);
        if w_fits64(d) && w_low64(d) < ev_nblobs {
            let x = w_low64(d);
            if x >= 64 {
                rt_fatal(99); return 0;      // ev_blobs holds 64 hashes (tx.tl caps ev_nblobs)
            }
            w_copy(d, ev_blobs + 32 * x);
        } else {
            w_zero(d);
        }
        return EvStatus.Cont;
    }
    if op == 0x4a {
        return ev_pushw(ev_blobfee) + EvStatus.Cont;
    }
    if op == 0x4f {
        return tp_op_millis();    // tempo.tl (op_valid only T0..T1B)
    }
    return EvStatus.Err;
}

fn ev_jump_ok(d: u64) -> u64 {
    if w_fits64(d) == 0 {
        return 0;
    }
    let x = w_low64(d);
    if x >= cf_clen {
        return 0;
    }
    let jn = cf_clen;
    if ev_ld8(ev_jdwin(jn), jn, x) != 1 {
        return 0;
    }
    cf_pc = x;
    return 1;
}

@grant(rawstate) @span(stk, EV_STKB) fn ev_flow(op: u64, stk: u64) -> u64 {
    if op == 0x56 {
        let d = ev_a(0);
        let h = cf_sp;
        ev_pop(1);
        if ev_jump_ok(d) == 0 {
            cf_sp = h;
            return EvStatus.Err;
        }
        return EvStatus.Cont;
    }
    if op == 0x57 {
        let d = ev_a(0);
        let c = ev_a(1);
        let h = cf_sp;
        ev_pop(2);
        if w_is_zero(c) {
            ev_pc_add(1);
            return EvStatus.Cont;
        }
        if ev_jump_ok(d) == 0 {
            cf_sp = h;
            return EvStatus.Err;
        }
        return EvStatus.Cont;
    }
    ev_pc_add(1);
    if op == 0x50 {
        ev_pop(1);
        return EvStatus.Cont;
    }
    if op == 0x51 {
        if ev_mem_u(ev_a(0), 32) == 0 {
            return EvStatus.Err;
        }
        w_from_be(ev_a(0), cf_mem, ev_moff, 32);
        return EvStatus.Cont;
    }
    if op == 0x52 {
        if ev_mem_u(ev_a(0), 32) == 0 {
            return EvStatus.Err;
        }
        w_to_be(cf_mem, ev_moff, ev_a(1));
        ev_pop(2);
        return EvStatus.Cont;
    }
    if op == 0x53 {
        if ev_mem_u(ev_a(0), 1) == 0 {
            return EvStatus.Err;
        }
        let mn = ev_mul(cf_mwords, 32);
        ev_st8(ev_mwin(0, mn), mn, ev_moff, w_ld(stk + (EV_SLO - 64) + (cf_sp << 5), 0) & 255);
        ev_pop(2);
        return EvStatus.Cont;
    }
    if op == 0x54 {
        if ev_cold_slot_skip(ev_a(0), ev_sub(gp(GP_COLD_SLOAD), gp(GP_WARM))) {
            return EvStatus.Err;
        }
        let e1 = sx_sfind(0, cf_self, ev_a(0), 1);
        if e1 == 0 || e1 > SX_MAXS {
            rt_fatal(99); return 0;
        }
        let e = e1 - 1;
        let g = gp(GP_WARM);
        if sx_warm_slot(e) {
            g = gp(GP_COLD_SLOAD);
        }
        if ev_use(g) == 0 {
            return EvStatus.Err;
        }
        w_copy(ev_a(0), sx_ent(e) + 40);
        return EvStatus.Cont;
    }
    if op == 0x55 {
        return ev_sstore();
    }
    if op == 0x58 {
        return ev_push64(ev_sub(cf_pc, 1)) + EvStatus.Cont;
    }
    if op == 0x59 {
        return ev_push64(ev_mul(cf_mwords, 32)) + EvStatus.Cont;
    }
    if op == 0x5a {
        return ev_push64(cf_gas) + EvStatus.Cont;
    }
    if op == 0x5b {
        return EvStatus.Cont;
    }
    if op == 0x5c {
        let e = sx_sfind(1, cf_self, ev_a(0), 0);
        if e > SX_MAXT {
            rt_fatal(99); return 0;
        }
        if e == 0 {
            w_zero(ev_a(0));
        } else {
            w_copy(ev_a(0), sx_tent(e - 1) + 40);
        }
        return EvStatus.Cont;
    }
    if op == 0x5d {
        if cf_static {
            return EvStatus.Err;
        }
        let e1 = sx_sfind(1, cf_self, ev_a(0), 1);
        if e1 == 0 || e1 > SX_MAXT {
            rt_fatal(99); return 0;
        }
        let e = e1 - 1;
        if w_eq(sx_tent(e) + 40, ev_a(1)) == 0 {
            sx_t_write(e, ev_a(1));
        }
        ev_pop(2);
        return EvStatus.Cont;
    }
    if op == 0x5e {
        let dw = ev_a(0);
        let sw = ev_a(1);
        let zw = ev_a(2);
        if ev_mem(sw, zw) == 0 {
            return EvStatus.Err;
        }
        let so = ev_moff;
        if ev_copy_cost(dw, zw) == 0 {
            return EvStatus.Err;
        }
        let n = ev_size(zw);
        if n > 0 {
            ev_move(ev_add(cf_mem, ev_moff), ev_add(cf_mem, so), n);
        }
        ev_pop(3);
        return EvStatus.Cont;
    }
    if op == 0x5f {
        return ev_push64(0) + EvStatus.Cont;
    }
    return EvStatus.Err;
}

// EIP-2200 / 2929 / 3529 SSTORE.
@grant(rawstate) fn ev_sstore() -> u64 {
    if cf_static {
        return EvStatus.Err;
    }
    if cf_gas <= gp(GP_SSTORE_STIPEND) {
        return EvStatus.Err;
    }
    if ev_cold_slot_skip(ev_a(0), gp(GP_COLD_SLOAD)) {
        return EvStatus.Err;
    }
    let key = ev_a(0);
    let val = ev_a(1);
    let e1 = sx_sfind(0, cf_self, key, 1);
    if e1 == 0 || e1 > SX_MAXS {
        rt_fatal(99); return 0;
    }
    let e = e1 - 1;
    let ea = sx_ent(e);
    let cur = ea + 40;
    let orig = ea + 72;
    let g = 0;
    if sx_warm_slot(e) {
        g = gp(GP_COLD_SLOAD);
    }
    let warm = gp(GP_WARM);
    let rf = 0;
    if w_eq(cur, val) {
        g = ev_add(g, warm);
    } else if w_eq(orig, cur) {
        if w_is_zero(orig) {
            g = ev_add(g, gp(GP_SSTORE_SET));
        } else {
            g = ev_add(g, gp(GP_SSTORE_RESET));
            if w_is_zero(val) {
                rf = gp(GP_SSTORE_CLEAR_REFUND);
            }
        }
    } else {
        g = ev_add(g, warm);
        if w_is_zero(orig) == 0 {
            if w_is_zero(cur) {
                rf = neg(gp(GP_SSTORE_CLEAR_REFUND));
            } else if w_is_zero(val) {
                rf = gp(GP_SSTORE_CLEAR_REFUND);
            }
        }
        if w_eq(orig, val) {
            if w_is_zero(orig) {
                rf = wadd(rf, gp(GP_SSTORE_SET_REFUND));
            } else {
                rf = wadd(rf, ev_sub(gp(GP_SSTORE_RESET), warm));
            }
        }
    }
    if ev_use(g) == 0 {
        return EvStatus.Err;
    }
    if tempo_at(Fork.T7) && tp_sstore_credits(cf_self, cur, val) == 0 {
        return EvStatus.Err;               // tempo.tl TIP-1060 storage credits
    }
    if rf != 0 {
        sx_refund_add(rf);
    }
    if w_eq(cur, val) == 0 {
        sx_sto_write(e, val);
    }
    ev_pop(2);
    return EvStatus.Cont;
}

// Reclaim the previous return data buffer when it is the newest allocation.
fn ev_drop_rd() -> u64 {
    let n = cf_rdlen;
    if n > 0 && n <= ev_ftop {
        let r = (n + 7) / 8 * 8;
        if r <= ev_ftop && cf_rd == ev_fh + (ev_ftop - r) {
            ev_ftop = ev_ftop - r;   // cf_rd - ev_fh
        }
    }
    cf_rd = 0;
    cf_rdlen = 0;
    return 0;
}

// Precompile n on in[0..len) with gas: status as a frame's; sets ev_r_*.
@span(inp, n) @pre(i < SX_MAXA) fn ev_precompile(i: u64, inp: u64, n: u64, gas: Gas) -> EvStatus {
    if tempo_on() && tp_is_precompile(acct_addr(i)) {
        return tp_precompile(i, inp, n, gas);   // tempo.tl
    }
    let p = w_ld(acct_addr(i), 0);
    let r = pc_call(p, inp, 0, n, gas);
    if r == 2 {
        evm_unsupported = 1;
    }
    if r != 0 {
        ev_r_gas = 0;
        ev_r_out = 0;
        ev_r_len = 0;
        return EvStatus.Err;
    }
    ev_r_gas = ev_sub(gas, pc_gas);
    ev_r_len = pc_out_len;
    ev_r_out = ev_alloc_nz(pc_out_len);
    ev_move(ev_r_out, pc_out, pc_out_len);
    return EvStatus.Ok;
}

// The tracer's frame for a call (trace.tl, revm's call inspector): from the
// running contract to the target for CALL / STATICCALL, from the running
// contract to the code's address for DELEGATECALL / CALLCODE; a
// DELEGATECALL carries the running frame's value.
@span(inp, n) @pre(target < SX_MAXA) fn ev_tr_call(op: u64, target: u64, vw: u64, inp: u64, n: u64, gas: Gas) -> u64 {
    let kind = TraceKind.Call;
    let v = vw;
    if op == 0xfa {
        kind = TraceKind.StaticCall;
        v = 0;
    } else if op == 0xf4 {
        kind = TraceKind.DelegateCall;
        v = cf_value;
    } else if op == 0xf2 {
        kind = TraceKind.CallCode;
    }
    return tr_enter(kind, acct_addr(cf_self), acct_addr(target), v, inp, n, gas);
}

// CALL CALLCODE DELEGATECALL STATICCALL.
// CALL CALLCODE DELEGATECALL STATICCALL up to the frame: operands, memory
// expansion, gas and the forwarded gas; EvStatus.Err, or EvStatus.Cont with ec_* set
// for ev_call (which reads them before anything can run a frame).
var ec_hasv: u64;
var ec_nz: u64;
@range(67108864) var ec_ioff: u64;
var ec_isz: u64;
@range(67108864) var ec_ooff: u64;
var ec_osz: u64;
@range(65535) var ec_target: u64;
@range(65535) var ec_codei: u64;
var ec_send: u64;

fn ev_call_pre(op: u64) -> u64 {
    let has_value = op == 0xf1 || op == 0xf2;
    let k = 2;
    let vw = ev_tw(1);
    w_zero(vw);
    if has_value {
        w_copy(vw, ev_a(2));
        k = 3;
    }
    let nz = w_is_zero(vw) == 0;
    if op == 0xf1 && nz && cf_static {
        return EvStatus.Err;
    }
    if ev_mem(ev_a(k), ev_a(k + 1)) == 0 {
        return EvStatus.Err;
    }
    let ioff = ev_moff;
    let isz = ev_size(ev_a(k + 1));
    if ev_mem(ev_a(k + 2), ev_a(k + 3)) == 0 {
        return EvStatus.Err;
    }
    let ooff = ev_moff;
    let osz = ev_size(ev_a(k + 3));
    let pre = gp(GP_WARM);
    if nz {
        pre = ev_add(pre, gp(GP_CALL_VALUE));
    }
    if ev_cold_acct_skip(1, pre) {
        return EvStatus.Err;
    }
    let target = ev_addr_arg(1);
    tp_code_load(target);
    let cost = ev_access(target);
    if nz {
        cost = ev_add(cost, gp(GP_CALL_VALUE));
        if op == 0xf1 && (sx_live[target] == 0 || sx_empty(target)) {
            cost = ev_add(cost, gp(GP_NEW_ACCOUNT));
        }
    }
    let codei = target;
    let dl = ev_delegate(target);
    if dl > SX_MAXA {
        rt_fatal(99); return 0;
    }
    if dl != 0 {
        codei = dl - 1;
        tp_code_load(codei);
        cost = ev_add(cost, ev_access(codei));
    }
    if ev_use(cost) == 0 {
        return EvStatus.Err;
    }
    let avail = ev_sub(cf_gas, cf_gas / 64);
    let gw = ev_a(0);
    let send = avail;
    if w_fits64(gw) && w_low64(gw) < avail {
        send = w_low64(gw);
    }
    cf_gas = ev_sub(cf_gas, send);
    if ev_trace == 3 {
        tr_step_cost();              // revm ends a call's step once the gas is forwarded
    }
    if nz {
        send = ev_add(send, gp(GP_CALL_STIPEND));
    }
    ev_pop(k + 4);
    ev_pc_add(1);
    ev_drop_rd();
    ec_hasv = has_value;
    ec_nz = nz;
    ec_ioff = ioff;
    ec_isz = isz;
    ec_ooff = ooff;
    ec_osz = osz;
    ec_target = target;
    ec_codei = codei;
    ec_send = send;
    return EvStatus.Cont;
}

// ev_call's end: gas back, the return data and its copy into memory.
fn ev_call_out(st: EvStatus, ooff: u64, osz: u64) -> u64 {
    cf_gas = ev_add(cf_gas, ev_r_gas);
    cf_rd = ev_r_out;
    cf_rdlen = ev_r_len;
    let n = osz;
    if cf_rdlen < n {
        n = cf_rdlen;
    }
    if n > 0 {
        ev_move(ev_add(cf_mem, ooff), cf_rd, n);
    }
    return ev_push64(st == EvStatus.Ok) + EvStatus.Cont;
}

@rec(EV_REC) fn ev_call(r: u64, op: u64) -> u64 {
    if ev_call_pre(op) != EvStatus.Cont {
        return EvStatus.Err;
    }
    let has_value = ec_hasv;
    let nz = ec_nz;
    let vw = ev_tw(1);
    let ioff = ec_ioff;
    let isz = ec_isz;
    let ooff = ec_ooff;
    let osz = ec_osz;
    let target = ec_target;
    let codei = ec_codei;
    let send = ec_send;
    let inp = ev_mwin(ioff, isz);
    if cf_depth >= EV_MAXDEPTH || r < 5 || (has_value && nz && ev_bal_lt(cf_self, vw)) {
        if tr_on == 1 {
            // revm's inspector sees the call, then its result without a frame
            ev_tr_call(op, target, vw, inp, isz, send);
            if cf_depth >= EV_MAXDEPTH || r < 5 {
                tr_fail(Halt.CallTooDeep);
            } else {
                tr_fail(Halt.OutOfFunds);
            }
            tr_exit(EvStatus.Err, send, 0, 0);
        }
        cf_gas = ev_add(cf_gas, send);
        return ev_push64(0) + EvStatus.Cont;
    }
    let depth = cf_depth + 1;
    let snap = jr_n;
    let self = target;
    let caller = cf_self;
    let value = vw;
    let stat = cf_static;
    let pre = ev_is_precompile(target);
    if tr_on == 1 {
        ev_tr_call(op, target, vw, inp, isz, send);
        if pre {
            tr_mark_pre();
        }
    }
    if op == 0xf1 {
        if sx_live[target] == 0 {
            if pre == 0 && nz == 0 {
                if tr_on == 1 {
                    tr_exit(EvStatus.Ok, send, 0, 0);
                }
                cf_gas = ev_add(cf_gas, send);
                return ev_push64(1) + EvStatus.Cont;
            }
            sx_make_live(target);
        }
        sx_touch_j(target);
        ev_transfer(cf_self, target, vw);
    } else if op == 0xf2 {
        self = cf_self;
    } else if op == 0xf4 {
        self = cf_self;
        caller = cf_caller;
        value = ev_valp();
    } else {
        stat = 1;
        if sx_live[target] {
            sx_touch_j(target);
        }
    }
    let st = EvStatus.Ok;
    if pre {
        ev_pc_static = stat | cf_static;           // tempo seam: TIP-20 mutate() under STATICCALL
        ev_pc_delegate = op == 0xf2 || op == 0xf4;  // tempo seam: DelegateCallNotAllowed
        st = ev_precompile(target, inp, isz, send);
        ev_pc_static = 0;
        ev_pc_delegate = 0;
    } else if sx_clen[codei] == 0 {
        ev_r_gas = send;
        ev_r_out = 0;
        ev_r_len = 0;
    } else {
        let ccl = sx_clen[codei];
        if op == 0xf4 {
            st = EvStatus(ev_exec_frame(r - 1, ev_sxcode(codei, ccl), ccl, self, caller, ev_valp(), inp, isz, stat, send, depth));   // value is cf_value
        } else {
            st = ev_exec_frame(r - 1, ev_sxcode(codei, ccl), ccl, self, caller, vw, inp, isz, stat, send, depth);         // value is vw
        }
    }
    if st != EvStatus.Ok {
        jr_revert(snap);
    }
    if tr_on == 1 {
        tr_exit(st, ev_r_gas, ev_r_out, ev_r_len);
    }
    return ev_call_out(st, ooff, osz);
}

// Address of CREATE: keccak(rlp([sender, nonce]))[12:] into d.
@span(d, 32) @pre(sender < SX_MAXA) fn ev_create_addr(d: u64, sender: u64, nonce: Nonce) -> u64 {
    let b = ev_bufp();
    w_to_be(b, 128, acct_addr(sender));
    ev_st8(b, 256, 1, 0x94);
    let i = 0;
    while i < 20 fuel 20 {
        ev_st8(b, 256, 2 + i, ev_ld8(b, 256, 140 + i));
        i = i + 1;
    }
    let p = 22;
    if nonce == 0 {
        ev_st8(b, 256, p, 0x80);
        p = p + 1;
    } else if nonce < 128 {
        ev_st8(b, 256, p, nonce);
        p = p + 1;
    } else {
        let nb = 0;
        let v = nonce;
        while v > 0 && nb < 8 fuel 9 {     // a nonce has at most 8 bytes
            nb = nb + 1;
            v = v >> 8;
        }
        ev_st8(b, 256, p, 0x80 + nb);
        let j = 0;
        while j < nb fuel 8 {
            ev_st8(b, 256, p + nb - j, (nonce >> (8 * j)) & 255);   // big-endian, last byte first
            j = j + 1;
        }
        p = p + 1 + nb;
    }
    ev_st8(b, 256, 0, 0xc0 + p - 1);
    w_keccak(d, b, 0, p);
    w_st(d, 2, w_ld(d, 2) & 0xffffffff);
    w_st(d, 3, 0);
    return 0;
}

// Address of CREATE2: keccak(0xff ++ sender ++ salt ++ keccak(init))[12:].
@pre(sender < SX_MAXA) fn ev_create2_addr(d: u64, sender: u64, salt: u64, init: u64, n: u64) -> u64 {
    let b = ev_bufp();
    w_to_be(b, 128, acct_addr(sender));
    ev_st8(b, 256, 0, 0xff);
    let i = 0;
    while i < 20 fuel 20 {
        ev_st8(b, 256, 1 + i, ev_ld8(b, 256, 140 + i));
        i = i + 1;
    }
    w_to_be(b, 21, salt);
    keccak256(init, n, b + 53);
    w_keccak(d, b, 0, 85);
    w_st(d, 2, w_ld(d, 2) & 0xffffffff);
    w_st(d, 3, 0);
    return 0;
}

// Runs a creation at account t from sender with value and init code; gas is
// what the new frame gets. Shared by CREATE/CREATE2 and create transactions.
// The caller did the nonce bump and warmed t. Returns the status; ev_r_gas
// is the gas left; on success t holds the code and ev_r_len is 0.
var ev_tr_c2: u64;          // 1 while ev_create runs a CREATE2 (the tracer's frame kind)

// A creation frame's end: on EvStatus.Ok, EIP-170 size, EIP-3541 0xef and the
// code deposit gas, then t's code; returns the status.
@pre(t < SX_MAXA) fn ev_deposit(st: EvStatus, t: u64, depth: u64) -> EvStatus {
    if st != EvStatus.Ok {
        return st;
    }
    let cl = ev_r_len;
    let bad = 0;
    if cl > gp(GP_MAX_CODE) {
        bad = 1;
    } else if cl > 0 && ev_ld8(ev_routp(cl), cl, 0) == 0xef {
        bad = 2;
    } else if ev_mul(gp(GP_CODE_DEPOSIT), cl) > ev_r_gas {
        bad = 3;
    }
    if bad != 0 {
        if depth == 0 {
            ev_halt_create = bad;
        }
        if tr_on == 1 {
            if bad == 1 {
                tr_fail(Halt.CodeSizeLimit);
            } else if bad == 2 {
                tr_fail(Halt.StartsWithEF);
            } else {
                tr_fail(Halt.OutOfGas);
            }
        }
        ev_r_gas = 0;
        ev_r_len = 0;
        return EvStatus.Err;
    }
    ev_r_gas = ev_sub(ev_r_gas, ev_mul(gp(GP_CODE_DEPOSIT), cl));
    if cl > 0 {
        let a = sx_halloc(cl);
        sx_bytes_copy(a, ev_r_out, cl);
        sx_set_code(t, a, cl);
    }
    ev_r_len = 0;
    return EvStatus.Ok;
}

@span(value, 32, init, n) @rec(EV_REC) @pre(r >= 6 && sender < SX_MAXA && t < SX_MAXA && depth <= 1025) fn ev_do_create(r: u64, sender: u64, t: u64, value: u64, init: u64, n: u64, gas: Gas, depth: u64) -> EvStatus {
    if tr_on == 1 {
        tr_enter(TraceKind(TraceKind.Create + ev_tr_c2), acct_addr(sender), acct_addr(t), value, init, n, gas);
        let st = ev_do_create1(r - 1, sender, t, value, init, n, gas, depth);
        if st == EvStatus.Ok {
            tr_exit(st, ev_r_gas, sx_code[t], sx_clen[t]);
        } else {
            tr_exit(st, ev_r_gas, ev_r_out, ev_r_len);
        }
        return st;
    }
    return ev_do_create1(r - 1, sender, t, value, init, n, gas, depth);
}

@unspecced("sets sx_nonce[t] of the created account to 1 through sx_set_nonce: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @span(value, 32, init, n) @rec(EV_REC) @pre(r >= 5 && sender < SX_MAXA && t < SX_MAXA && depth <= 1025) fn ev_do_create1(r: u64, sender: u64, t: u64, value: u64, init: u64, n: u64, gas: Gas, depth: u64) -> EvStatus {
    // EIP-7610 storage collision: Ethereum forks only. Tempo's EVM (evm2,
    // crates/evm2/src/evm/state/mod.rs:761-767 create_account) checks nonce
    // and code hash, never storage, and the chain follows it.
    if sx_nonce[t] != 0 || sx_clen[t] != 0 || (fork_is(gas_tempo, Fork.None) && sx_has_storage(t)) {
        if tr_on == 1 {
            tr_fail(Halt.Collision);
        }
        ev_r_gas = 0;
        ev_r_out = 0;
        ev_r_len = 0;
        return EvStatus.Err;
    }
    let snap = jr_n;
    if tempo_on() {
        sx_mask_created(t);
    }
    sx_mark_new(t);
    sx_set_nonce(t, 1);
    sx_touch_j(t);
    ev_transfer(sender, t, value);
    let st = EvStatus.Ok;
    if n > 0 {
        st = ev_exec_frame(r - 1, init, n, t, sender, value, 0, 0, 0, gas, depth);
    } else {
        ev_r_gas = gas;
        ev_r_out = 0;
        ev_r_len = 0;
    }
    st = ev_deposit(st, t, depth);
    if st != EvStatus.Ok {
        jr_revert(snap);
        if st == EvStatus.Err {
            ev_r_len = 0;
        }
    }
    return st;
}

// CREATE CREATE2 up to the depth and balance checks: operands, memory,
// init code gas; EvStatus.Err, or EvStatus.Cont with the init code at ecr_off, ecr_n.
@range(67108864) var ecr_off: Off;
var ecr_n: u64;

fn ev_create_pre(op: u64) -> EvStatus {
    if cf_static {
        return EvStatus.Err;
    }
    if tempo_create_allowed(cf_self) == 0 {
        return EvStatus.Err;               // seam: zone CONTRACT_DEPLOYER_ALLOWLIST (halt NotActivated)
    }
    if ev_mem(ev_a(1), ev_a(2)) == 0 {
        return EvStatus.Err;
    }
    let off = ev_moff;
    let n = ev_size(ev_a(2));
    if n > gp(GP_MAX_INITCODE) {
        return EvStatus.Err;
    }
    let g = ev_mul(gp(GP_INITCODE_WORD), ev_words(n));
    if op == 0xf5 {
        g = ev_add(g, ev_mul(gp(GP_KECCAK_WORD), ev_words(n)));
    }
    if ev_use(g) == 0 {
        return EvStatus.Err;
    }
    let vw = ev_tw(2);
    w_copy(vw, ev_a(0));
    let salt = ev_tw(3);
    if op == 0xf5 {
        w_copy(salt, ev_a(3));
        ev_pop(4);
    } else {
        ev_pop(3);
    }
    ev_pc_add(1);
    ev_drop_rd();
    ecr_off = off;
    ecr_n = n;
    return EvStatus.Cont;
}

// ev_create's end: gas back, the return data of a revert, the result.
@pre(t < SX_MAXA) fn ev_create_out(st: EvStatus, t: u64) -> u64 {
    cf_gas = ev_add(cf_gas, ev_r_gas);
    if st == EvStatus.Revert {
        cf_rd = ev_r_out;
        cf_rdlen = ev_r_len;
    }
    if st == EvStatus.Ok {
        return ev_pushw(acct_addr(t)) + EvStatus.Cont;
    }
    return ev_push64(0) + EvStatus.Cont;
}

@unspecced("bumps sx_nonce[cf_self] through sx_set_nonce: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @rec(EV_REC) fn ev_create(r: u64, op: u64) -> u64 {
    if ev_create_pre(op) != EvStatus.Cont {
        return EvStatus.Err;
    }
    let off = ecr_off;
    let n = ecr_n;
    let vw = ev_tw(2);
    let salt = ev_tw(3);
    let init = ev_mwin(off, n);
    if cf_depth >= EV_MAXDEPTH || r < 7 || ev_bal_lt(cf_self, vw) {
        if tr_on == 1 {
            // the inspector sees the creation, then its result without a frame
            let g0 = ev_sub(cf_gas, cf_gas / 64);
            let z = ev_tw(5);
            w_zero(z);
            tr_enter(TraceKind(TraceKind.Create + (op == 0xf5)), acct_addr(cf_self), z, vw, init, n, g0);
            if cf_depth >= EV_MAXDEPTH || r < 7 {
                tr_fail(Halt.CallTooDeep);
            } else {
                tr_fail(Halt.OutOfFunds);
            }
            tr_exit(EvStatus.Err, g0, 0, 0);
        }
        return ev_push64(0) + EvStatus.Cont;
    }
    let depth = cf_depth + 1;
    let nonce = sx_nonce[cf_self];
    if nonce == 18446744073709551615 {
        return ev_push64(0) + EvStatus.Cont;
    }
    let aw = ev_tw(4);
    if op == 0xf5 {
        ev_create2_addr(aw, cf_self, salt, init, n);
    } else {
        ev_create_addr(aw, cf_self, nonce);
    }
    sx_set_nonce(cf_self, nonce + 1);
    let gas = ev_sub(cf_gas, cf_gas / 64);
    if ev_trace == 3 {
        tr_step_cost();              // a create's step excludes the gas it forwards (a call's includes it)
    }
    cf_gas = ev_sub(cf_gas, gas);
    let t = sx_slot(aw);
    sx_warm_acct(t);
    // value word must survive the child frame: keep it per depth
    let v2 = ev_v2p();
    w_copy(v2, vw);
    ev_tr_c2 = op == 0xf5;
    let st = ev_do_create(r - 1, cf_self, t, v2, init, n, gas, depth);
    ev_tr_c2 = 0;
    return ev_create_out(st, t);
}

// EIP-6780 SELFDESTRUCT.
@unspecced("moves the balance through sx_set_bal (heap words no  term names)") fn ev_selfdestruct() -> EvStatus {
    if cf_static {
        return EvStatus.Err;
    }
    // A warm beneficiary costs nothing past the base 5000 (EIP-2929 adds
    // only the cold surcharge), so only a cold one needs gas left here.
    let pre = gp(GP_WARM);
    if cf_gas < pre {
        pre = 0;
    }
    if ev_cold_acct_skip(0, pre) {
        return EvStatus.Err;
    }
    let b = ev_addr_arg(0);
    let g = 0;
    if sx_warm_acct(b) {
        g = gp(GP_COLD_ACCOUNT);
    }
    let bal = ev_tw(5);
    w_copy(bal, acct_balance(cf_self));
    if w_is_zero(bal) == 0 && (sx_live[b] == 0 || sx_empty(b)) {
        g = ev_add(g, gp(GP_SELFDESTRUCT_NEW));
    }
    if ev_use(g) == 0 {
        return EvStatus.Err;
    }
    ev_pop(1);
    if tr_on == 1 {
        tr_selfdestruct(acct_addr(b), bal);
    }
    sx_make_live(b);
    sx_touch_j(b);
    if b != cf_self {
        ev_transfer(cf_self, b, bal);
    }
    if sx_new[cf_self] == 1 {
        if b == cf_self {
            w_zero(ev_tw(6));
            sx_set_bal(cf_self, ev_tw(6));
        }
        sx_mark_dead(cf_self);
    }
    cf_olen = 0;
    return EvStatus.Ok;
}
unitless ev_mwin.off "a byte offset into the frame's memory; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
