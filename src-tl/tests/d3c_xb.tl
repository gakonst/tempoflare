// d3c_xb.tl: the forked build child against its owner on one block
// (TL_D3C_XB=T, a smoke bench: the disk3 state driver over a bloated datadir
// v2, arguments as tests/node/state_disk3/run.sh gives them). At
// the driver's first block (drivers/node_state_disk.tl over a datadir v2
// store, ideally a bloated one) a setup block makes DXB_NS senders (an
// account and a balance in two TIP-20-like tokens each, and a fee
// collector slot) and commits it; with TL_D3C_XBP=1 (the default) a block
// of T such transactions is sealed above it as P, as a validator's next
// block executes on a parent not yet committed. Then TL_D3C_XBR rounds
// (default 6) alternate which goes first of:
//   own: the validator opens a block on P and executes T transactions
//        (state_account and state_set_account of the sender; sload and
//        sstore of the sender's and the recipient's balance in token 0, of
//        the sender's fee balance and the collector in token 1), roots it
//        (state_root: r3's close) and aborts it;
//   kid: d3c_arm on P, fork; the child claims, opens the block, executes
//        the same kind of T transactions, dumps its write set (ovl_dump)
//        into shared memory and exits; the validator then opens the block
//        on P, loads it (ovl_load), roots it and aborts it.
// The recipient is a fresh random slot of token 0 for TL_D3C_XBF percent
// of the transactions (default 100: absent keys, which a bloated store
// answers through its whole lookup), else one of the senders' balances.
// Each run draws its own fresh keys, so neither run warms the other's.
// With TL_D3C_XBW=1 the runs write back at the block's end, as exec's
// batched write-back (exec/tempo.tl tp_bat_flush) does: each transaction
// reads its keys (a key the block already read is taken from the bench's
// own list, as exec's cache answers it), keeping the handle each slot read
// left in if_shint, and the block's end writes each account once, then each
// slot once with its handle in if_shint, in a scattered order (exec's lists
// are sorted by its own entry index); wb_us= is that write-back, and the
// child's hd= / hm= its handles taken and refused (node/state_disk3_rd.tl).
// "xb own|kid r= ..." per run; the bench exits 0 after the last round.
// Never linked into a node.

const DXB_NS = 1000;
const DXB_WB = 134217728;          // the write set's buffer (shared)
const DXB_CB = 4096;               // the child's words (shared)

var dxb_ready: u64;
var dxb_t: u64;                    // TL_D3C_XB: transactions per block
var dxb_r: u64;                    // TL_D3C_XBR: rounds
var dxb_f: u64;                    // TL_D3C_XBF: fresh recipients (percent)
var dxb_p: u64;                    // TL_D3C_XBP: a pending parent
var dxb_n: u64;                    // TL_D3C_XBN: the expiring-nonce mark per transaction
var dxb_wbk: u64;                  // TL_D3C_XBW: write back at the block's end
var dxb_fns: u64;                  // the last block's write-back (ns)
var dxb_rng: u64;
var dxb_cp: u64;
var dxb_wb: u64;
var dxb_k1: [u8; 16] = "TL_D3C_XB=";
var dxb_k2: [u8; 16] = "TL_D3C_XBR=";
var dxb_k3: [u8; 16] = "TL_D3C_XBF=";
var dxb_k4: [u8; 16] = "TL_D3C_XBP=";
var dxb_k5: [u8; 16] = "TL_D3C_XBN=";
var dxb_k6: [u8; 16] = "TL_D3C_XBW=";
var dxb_a: [u8; 32];               // a sender
var dxb_tk0: [u8; 32];             // token 0
var dxb_tk1: [u8; 32];             // token 1
var dxb_sk: [u8; 32];              // a sender's balance slot
var dxb_rk: [u8; 32];              // a recipient's
var dxb_ck: [u8; 32];              // the collector's
var dxb_v: [u8; 32];
var dxb_bal: [u8; 32];
var dxb_ch: [u8; 32];
var dxb_root: [u8; 32];
var dxb_dg: [u8; 32];              // the setup block's digest
var dxb_pd: [u8; 32];              // P's digest
var dxb_wst: [u8; 16];
var dxb_m_own: [u8; 16] = "xb own r=";
var dxb_m_kid: [u8; 16] = "xb kid r=";
var dxb_m_ex: [u8; 16] = " exec_us=";
var dxb_m_ns: [u8; 16] = " ns_tx=";
var dxb_m_rt: [u8; 16] = " root_us=";
var dxb_m_af: [u8; 16] = " afill=";
var dxb_m_sf: [u8; 16] = " sfill=";
var dxb_m_ld: [u8; 16] = " load_us=";
var dxb_m_dp: [u8; 16] = " dump_us=";
var dxb_m_ws: [u8; 16] = " ws=";
var dxb_m_fw: [u8; 16] = " fork_us=";
var dxb_m_cl: [u8; 16] = " claim_us=";
var dxb_m_rd: [u8; 16] = " reads=";
var dxb_m_mi: [u8; 16] = " misses=";
var dxb_m_rp: [u8; 16] = " repins=";
var dxb_m_wt: [u8; 16] = " waits=";
var dxb_m_ch: [u8; 16] = " chit=";
var dxb_m_ex2: [u8; 16] = " exit=";
var dxb_m_wb: [u8; 16] = " wb_us=";
var dxb_m_hd: [u8; 16] = " hd=";
var dxb_m_hm: [u8; 16] = " hm=";

@span(p, n) fn dxb_say(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let c = load8(p + i);
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

@span(m, 16) fn dxb_kv(m: u64, v: u64) -> u64 {
    dxb_say(m, 16);
    return put_num(v);
}

@span(return, DXB_CB) fn dxb_c() -> u64 {
    if dxb_cp == 0 {
        exit(95);
    }
    return mpt_sl(dxb_cp, DXB_CB, 0, DXB_CB);
}

@span(return, DXB_WB) fn dxb_w() -> u64 {
    if dxb_wb == 0 {
        exit(95);
    }
    return mpt_sl(dxb_wb, DXB_WB, 0, DXB_WB);
}

fn dxb_init() -> u64 {
    if dxb_ready == 1 {
        return dxb_t;
    }
    dxb_ready = 1;
    dxb_t = d3_env_num(bufaddr(dxb_k1), 10, 0, 0);
    dxb_r = d3_env_num(bufaddr(dxb_k2), 11, 6, 1);
    dxb_f = d3_env_num(bufaddr(dxb_k3), 11, 100, 0);
    dxb_p = d3_env_num(bufaddr(dxb_k4), 11, 1, 0);
    dxb_n = d3_env_num(bufaddr(dxb_k5), 11, 0, 0);
    dxb_wbk = d3_env_num(bufaddr(dxb_k6), 11, 0, 0);
    if dxb_t > 200000 {
        dxb_t = 200000;
    }
    if dxb_t != 0 {
        dxb_cp = v2l_shm(DXB_CB);
        dxb_wb = v2l_shm(DXB_WB);
    }
    if dxb_t != 0 && dxb_wbk == 1 {
        dxb_lp = mpt_block(DXB_LB, 1);
    }
    dxb_rng = 0x2545F4914F6CDD1D;
    let t0 = bufaddr(dxb_tk0);
    pf_zero(t0, 32);
    pf_w64(t0, 32, 0, 0xC020);
    let t1 = bufaddr(dxb_tk1);
    pf_zero(t1, 32);
    pf_w64(t1, 32, 0, 0xC020);
    pf_w64(t1, 32, 12, 0x0100000000000000);
    let ck = bufaddr(dxb_ck);
    pf_zero(ck, 32);
    pf_w64(ck, 32, 0, 0xC0113C7012);
    return dxb_t;
}

// ns per transaction of a block that took x ns.
fn dxb_per(x: u64) -> u64 {
    let t = dxb_t;
    if t == 0 {
        return 0;
    }
    return x / t;
}

fn dxb_rand() -> u64 {
    let x = dxb_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    dxb_rng = x;
    return x;
}

// Sender i's address into dxb_a, its balance slot into dxb_sk.
fn dxb_sender(i: u64) -> u64 {
    let a = bufaddr(dxb_a);
    pf_zero(a, 32);
    pf_w64(a, 32, 0, 0x5E5E5E5E5E5E5E5E);
    pf_w64(a, 32, 12, wadd(i, 0x1000));
    let s = bufaddr(dxb_sk);
    pf_zero(s, 32);
    pf_w64(s, 32, 0, wadd(i, 0x1000));
    pf_w64(s, 32, 24, 0xBA1A11CE);
    return 0;
}

// The value at dxb_v plus one (its last word).
fn dxb_bump() -> u64 {
    let v = bufaddr(dxb_v);
    return pf_w64(v, 32, 24, wadd(pf_r64(v, 32, 24), 1));
}

// One balance read and written: slot k of token tk.
@span(tk, 32, k, 32) fn dxb_rw(tk: u64, k: u64) -> u64 {
    let a = mpt_sl(tk, 32, 0, 20);
    let v = bufaddr(dxb_v);
    state_sload(a, k, v);
    dxb_bump();
    return state_sstore(a, k, v);
}

// Transaction t of a block.
fn dxb_tx(t: u64, fresh: u64) -> u64 {
    dxb_sender(t % DXB_NS);
    let a = mpt_sl(bufaddr(dxb_a), 32, 0, 20);
    state_account(a, bufaddr(dxb_bal), bufaddr(dxb_ch));
    let n = if_nonce;
    state_set_account(a, wadd(n, 1), bufaddr(dxb_bal), bufaddr(d3_kempty));
    dxb_rw(bufaddr(dxb_tk0), bufaddr(dxb_sk));
    let rk = bufaddr(dxb_rk);
    if fresh == 1 && dxb_rand() % 100 < dxb_f {
        pf_w64(rk, 32, 0, dxb_rand());
        pf_w64(rk, 32, 8, dxb_rand());
        pf_w64(rk, 32, 16, dxb_rand());
        pf_w64(rk, 32, 24, dxb_rand());
    } else {
        pf_zero(rk, 32);
        pf_w64(rk, 32, 0, wadd(wmul(t, 7) % DXB_NS, 0x1000));
        pf_w64(rk, 32, 24, 0xBA1A11CE);
    }
    dxb_rw(bufaddr(dxb_tk0), rk);
    dxb_rw(bufaddr(dxb_tk1), bufaddr(dxb_sk));
    dxb_rw(bufaddr(dxb_tk1), bufaddr(dxb_ck));
    if dxb_n == 1 {
        // the expiring-nonce precompile's check_and_mark
        dxb_nonce(t);
    }
    return 0;
}

fn dxb_block(fresh: u64) -> u64 {
    dxb_fns = 0;
    if fresh == 1 && dxb_wbk == 1 {
        return dxb_block_wb();
    }
    let t = 0;
    while t < dxb_t && t < 200000 fuel 200000 {
        dxb_tx(t, fresh);
        t = t + 1;
    }
    return 0;
}

// --- the write-back at the block's end (TL_D3C_XBW=1) ---------------------------------
// The list: one entry per key the block wrote, kind 0 a slot of token 0, 1 of
// token 1, 2 an account; the handle its read left (if_shint); the key (a slot,
// or the address); the value to write; an account's nonce. A key is found
// again by its sender (dxb_dg: sender i's token-0 balance at i, token-1 at
// DXB_NS + i, its account at 2 * DXB_NS + i, the collector at 3 * DXB_NS),
// stamped with the block's serial.
const DXB_LN = 1048576;            // entries at most
const DXB_LE = 88;                 // kind 8 | handle 8 | key 32 | value 32 | nonce 8
const DXB_LB = 92274688;           // DXB_LN * DXB_LE
const DXB_DN = 3001;
var dxb_lp: u64;
var dxb_ln: u64;
var dxb_ser: u64;
var dxb_ds: [u64; 3001];           // the serial an entry was listed in
var dxb_di: [u64; 3001];           // that entry

@span(return, DXB_LE) fn dxb_le(i: u64) -> u64 {
    if dxb_lp == 0 || i >= DXB_LN {
        exit(95);
    }
    return mpt_sl(dxb_lp, DXB_LB, wmul(i, DXB_LE), DXB_LE);
}

// Key d's entry + 1 in this block (0 none; d >= DXB_DN: never listed).
fn dxb_dget(d: u64) -> u64 {
    if d >= DXB_DN || dxb_ds[d] != dxb_ser {
        return 0;
    }
    return wadd(dxb_di[d], 1);
}

fn dxb_dset(d: u64, i: u64) -> u64 {
    if d < DXB_DN {
        dxb_ds[d] = dxb_ser;
        dxb_di[d] = i;
    }
    return 0;
}

// An entry listed: kind, handle, key, value; its index.
@span(k, 32, v, 32) fn dxb_ladd(kind: u64, h: u64, k: u64, v: u64) -> u64 {
    let i = dxb_ln;
    let e = dxb_le(i);
    dxb_ln = wadd(i, 1);
    pf_w64(e, DXB_LE, 0, kind);
    pf_w64(e, DXB_LE, 8, h);
    rlp_copy_from(e, DXB_LE, 16, k, 32, 0, 32);
    rlp_copy_from(e, DXB_LE, 48, v, 32, 0, 32);
    pf_w64(e, DXB_LE, 80, 0);
    return i;
}

// Token kind's address (0 or 1).
@span(return, 32) fn dxb_tok(kind: u64) -> u64 {
    if kind == 1 {
        return mpt_sl(bufaddr(dxb_tk1), 32, 0, 32);
    }
    return mpt_sl(bufaddr(dxb_tk0), 32, 0, 32);
}

// Slot k of token kind (0 or 1) read once in the block (key d: dxb_dg's index,
// DXB_DN none) and its listed value plus one.
@span(k, 32) fn dxb_rwb(kind: u64, k: u64, d: u64) -> u64 {
    let i = dxb_dget(d);
    if i == 0 {
        let v = bufaddr(dxb_v);
        if_shint = 0;
        state_sload(mpt_sl(dxb_tok(kind), 32, 0, 20), k, v);
        let h = if_shint;
        if_shint = 0;
        i = wadd(dxb_ladd(kind, h, k, v), 1);
        dxb_dset(d, wsub(i, 1));
    }
    let e = dxb_le(wsub(i, 1));
    return pf_w64(e, DXB_LE, 72, wadd(pf_r64(e, DXB_LE, 72), 1));
}

// Transaction t, its writes listed.
fn dxb_tx_wb(t: u64) -> u64 {
    let sid = t % DXB_NS;
    dxb_sender(sid);
    let a = mpt_sl(bufaddr(dxb_a), 32, 0, 20);
    let d = wadd(wmul(2, DXB_NS), sid);
    let i = dxb_dget(d);
    if i == 0 {
        state_account(a, bufaddr(dxb_bal), bufaddr(dxb_ch));
        i = wadd(dxb_ladd(2, 0, bufaddr(dxb_a), bufaddr(dxb_bal)), 1);
        pf_w64(dxb_le(wsub(i, 1)), DXB_LE, 80, if_nonce);
        dxb_dset(d, wsub(i, 1));
    }
    let e = dxb_le(wsub(i, 1));
    pf_w64(e, DXB_LE, 80, wadd(pf_r64(e, DXB_LE, 80), 1));
    dxb_rwb(0, bufaddr(dxb_sk), sid);
    let rk = bufaddr(dxb_rk);
    let rd = DXB_DN;
    if dxb_rand() % 100 < dxb_f {
        pf_w64(rk, 32, 0, dxb_rand());
        pf_w64(rk, 32, 8, dxb_rand());
        pf_w64(rk, 32, 16, dxb_rand());
        pf_w64(rk, 32, 24, dxb_rand());
    } else {
        rd = wmul(t, 7) % DXB_NS;
        pf_zero(rk, 32);
        pf_w64(rk, 32, 0, wadd(rd, 0x1000));
        pf_w64(rk, 32, 24, 0xBA1A11CE);
    }
    dxb_rwb(0, rk, rd);
    dxb_rwb(1, bufaddr(dxb_sk), wadd(DXB_NS, sid));
    dxb_rwb(1, bufaddr(dxb_ck), wmul(3, DXB_NS));
    if dxb_n == 1 {
        dxb_nonce(t);
    }
    return 0;
}

// The block's end: every account written, then every slot with its handle,
// each list in a scattered order (a stride prime to its length).
fn dxb_flush() -> u64 {
    let n = dxb_ln;
    if n == 0 || n > DXB_LN {
        return 0;
    }
    let st = 7919;
    if n % st == 0 {
        st = 1;
    }
    let pass = 0;
    while pass < 2 fuel 2 {
        let q = 0;
        while q < n && q < DXB_LN fuel DXB_LN {
            let e = dxb_le(wmul(q, st) % n);
            let kind = pf_r64(e, DXB_LE, 0);
            if pass == 0 && kind == 2 {
                state_set_account(mpt_sl(e, DXB_LE, 16, 20), pf_r64(e, DXB_LE, 80), mpt_sl(e, DXB_LE, 48, 32), bufaddr(d3_kempty));
            } else if pass == 1 && kind < 2 {
                if_shint = pf_r64(e, DXB_LE, 8);
                state_sstore(mpt_sl(dxb_tok(kind), 32, 0, 20), mpt_sl(e, DXB_LE, 16, 32), mpt_sl(e, DXB_LE, 48, 32));
                if_shint = 0;
            }
            q = q + 1;
        }
        pass = pass + 1;
    }
    return 0;
}

fn dxb_block_wb() -> u64 {
    dxb_ser = wadd(dxb_ser, 1);
    dxb_ln = 0;
    let t = 0;
    while t < dxb_t && t < 200000 fuel 200000 {
        dxb_tx_wb(t);
        t = t + 1;
    }
    let f0 = r3s_now();
    dxb_flush();
    dxb_fns = wsub(r3s_now(), f0);
    return 0;
}

@span(d, 32) fn dxb_dig(d: u64, k: u64) -> u64 {
    pf_zero(d, 32);
    pf_w64(d, 32, 0, 0xD3C0B3);
    return pf_w64(d, 32, 8, k);
}

// The child's exit code (128 + its signal when killed).
fn dxb_wait(pid: u64) -> u64 {
    let b = bufaddr(dxb_wst);
    pf_zero(b, 16);
    let it = 0;
    while it < 1000 fuel 1000 {
        if syscall6(61, pid, b, 0, 0, 0, 0) == pid {
            let st = pf_r64(b, 16, 0) & 0xFFFFFFFF;
            if (st & 127) == 0 {
                return (st >> 8) & 255;
            }
            return 128 + (st & 127);
        }
        it = it + 1;
    }
    return 255;
}

// P: the digest the runs open on (0: the head).
fn dxb_par() -> u64 {
    if dxb_p == 0 {
        return 0;
    }
    return bufaddr(dxb_pd);
}

// Run k's draws: its own fresh keys and hashes (the child's draws do not
// move this process's generator).
fn dxb_seed(k: u64) -> u64 {
    dxb_rng = wadd(0x2545F4914F6CDD1D, wmul(k, 0x9E3779B97F4A7C15)) | 1;
    return 0;
}

fn dxb_own(r: u64) -> u64 {
    dxb_seed(wmul(r, 2));
    if ovl_open(dxb_par()) != IfRes.Ok || bk_state_begin_block(wadd(1000, r), 0) != IfRes.Ok {
        exit(77);
    }
    let a0 = d3_stat(3);
    let s0 = d3_stat(4);
    let t0 = r3s_now();
    dxb_block(1);
    let t1 = r3s_now();
    state_root(bufaddr(dxb_root));
    let t2 = r3s_now();
    bk_state_abort();
    dxb_kv(bufaddr(dxb_m_own), r);
    dxb_kv(bufaddr(dxb_m_ex), wsub(t1, t0) / 1000);
    dxb_kv(bufaddr(dxb_m_ns), dxb_per(wsub(t1, t0)));
    dxb_kv(bufaddr(dxb_m_rt), wsub(t2, t1) / 1000);
    dxb_kv(bufaddr(dxb_m_af), wsub(d3_stat(3), a0));
    dxb_kv(bufaddr(dxb_m_sf), wsub(d3_stat(4), s0));
    dxb_kv(bufaddr(dxb_m_wb), dxb_fns / 1000);
    put(10);
    return flush();
}

fn dxb_kid(r: u64) -> u64 {
    dxb_seed(wadd(wmul(r, 2), 1));
    let c = dxb_c();
    pf_zero(mpt_sl(c, DXB_CB, 0, 256), 256);
    ovl_open(dxb_par());
    let tf = r3s_now();
    let a = d3c_arm(dxb_par());
    if a == 0 {
        exit(76);
    }
    flush();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        let k0 = r3s_now();
        d3c_claim(a);
        let k1 = r3s_now();
        bk_state_begin_block(wadd(1000, r), 0);
        let k2 = r3s_now();
        dxb_block(1);
        let k3 = r3s_now();
        let wn = ovl_dump(0, dxb_w(), DXB_WB);
        let k4 = r3s_now();
        let c2 = dxb_c();
        pf_w64(c2, DXB_CB, 0, wn);
        pf_w64(c2, DXB_CB, 8, wsub(k3, k2));
        pf_w64(c2, DXB_CB, 16, wsub(k4, k3));
        pf_w64(c2, DXB_CB, 24, wsub(k1, k0));
        pf_w64(c2, DXB_CB, 32, wsub(k0, tf));
        pf_w64(c2, DXB_CB, 40, dxb_fns);
        pf_w64(c2, DXB_CB, 48, d3r_hstat(0));
        pf_w64(c2, DXB_CB, 56, d3r_hstat(1));
        let i = 0;
        while i < 10 fuel 10 {
            pf_w64(c2, DXB_CB, 64 + 8 * i, d3r_stat(i));
            i = i + 1;
        }
        if wn > DXB_WB {
            exit(84);
        }
        exit(0);
    }
    if pid >= 9223372036854775808 {
        d3c_unarm(a);
        exit(76);
    }
    d3c_park(a, pid);
    let code = dxb_wait(pid);
    d3c_reaped();
    let c3 = dxb_c();
    let wn2 = pf_r64(c3, DXB_CB, 0);
    if code != 0 || wn2 > DXB_WB {
        dxb_kv(bufaddr(dxb_m_kid), r);
        dxb_kv(bufaddr(dxb_m_ex2), code);
        put(10);
        flush();
        exit(77);
    }
    if ovl_open(dxb_par()) != IfRes.Ok || bk_state_begin_block(wadd(1000, r), 0) != IfRes.Ok {
        exit(77);
    }
    let a0 = d3_stat(3);
    let s0 = d3_stat(4);
    let l0 = r3s_now();
    if ovl_load(dxb_w(), wn2) != IfRes.Ok {
        exit(77);
    }
    let l1 = r3s_now();
    state_root(bufaddr(dxb_root));
    let l2 = r3s_now();
    bk_state_abort();
    let ex = pf_r64(c3, DXB_CB, 8);
    dxb_kv(bufaddr(dxb_m_kid), r);
    dxb_kv(bufaddr(dxb_m_ex), ex / 1000);
    dxb_kv(bufaddr(dxb_m_ns), dxb_per(ex));
    dxb_kv(bufaddr(dxb_m_ld), wsub(l1, l0) / 1000);
    dxb_kv(bufaddr(dxb_m_rt), wsub(l2, l1) / 1000);
    dxb_kv(bufaddr(dxb_m_af), wsub(d3_stat(3), a0));
    dxb_kv(bufaddr(dxb_m_sf), wsub(d3_stat(4), s0));
    dxb_kv(bufaddr(dxb_m_dp), pf_r64(c3, DXB_CB, 16) / 1000);
    dxb_kv(bufaddr(dxb_m_ws), wn2);
    dxb_kv(bufaddr(dxb_m_fw), pf_r64(c3, DXB_CB, 32) / 1000);
    dxb_kv(bufaddr(dxb_m_cl), pf_r64(c3, DXB_CB, 24) / 1000);
    dxb_kv(bufaddr(dxb_m_rd), pf_r64(c3, DXB_CB, 64));
    dxb_kv(bufaddr(dxb_m_mi), pf_r64(c3, DXB_CB, 72));
    dxb_kv(bufaddr(dxb_m_rp), pf_r64(c3, DXB_CB, 80));
    dxb_kv(bufaddr(dxb_m_ch), pf_r64(c3, DXB_CB, 104));
    dxb_kv(bufaddr(dxb_m_wt), pf_r64(c3, DXB_CB, 112));
    dxb_kv(bufaddr(dxb_m_wb), pf_r64(c3, DXB_CB, 40) / 1000);
    dxb_kv(bufaddr(dxb_m_hd), pf_r64(c3, DXB_CB, 48));
    dxb_kv(bufaddr(dxb_m_hm), pf_r64(c3, DXB_CB, 56));
    put(10);
    return flush();
}

// Sender i made: its account and its balances in both tokens.
fn dxb_setup1(i: u64) -> u64 {
    dxb_sender(i);
    pf_zero(bufaddr(dxb_v), 32);
    pf_w64(bufaddr(dxb_v), 32, 16, 0x1000000);
    state_set_account(mpt_sl(bufaddr(dxb_a), 32, 0, 20), 1, bufaddr(dxb_v), bufaddr(d3_kempty));
    state_sstore(mpt_sl(bufaddr(dxb_tk0), 32, 0, 20), bufaddr(dxb_sk), bufaddr(dxb_v));
    return state_sstore(mpt_sl(bufaddr(dxb_tk1), 32, 0, 20), bufaddr(dxb_sk), bufaddr(dxb_v));
}

// The setup block and P, then the rounds; exits.
fn dxb_run(step: u64) -> u64 {
    if dxb_init() == 0 {
        return 0;
    }
    bk_state_abort();
    ovl_home();
    if ovl_open(0) != IfRes.Ok || bk_state_begin_block(900, 0) != IfRes.Ok {
        exit(77);
    }
    let i = 0;
    while i < DXB_NS fuel DXB_NS {
        dxb_setup1(i);
        i = i + 1;
    }
    state_sstore(mpt_sl(bufaddr(dxb_tk1), 32, 0, 20), bufaddr(dxb_ck), bufaddr(dxb_v));
    state_root(bufaddr(dxb_root));
    dxb_dig(bufaddr(dxb_dg), 1);
    if ovl_seal(bufaddr(dxb_dg)) != IfRes.Ok || ovl_commit(bufaddr(dxb_dg)) != IfRes.Ok {
        exit(77);
    }
    if dxb_p != 0 {
        // P: a sealed block of T transactions above the head, not committed
        if ovl_open(bufaddr(dxb_dg)) != IfRes.Ok || bk_state_begin_block(901, 0) != IfRes.Ok {
            exit(77);
        }
        dxb_block(0);
        state_root(bufaddr(dxb_root));
        dxb_dig(bufaddr(dxb_pd), 2);
        if ovl_seal(bufaddr(dxb_pd)) != IfRes.Ok {
            exit(77);
        }
    }
    let r = 0;
    while r < dxb_r && r < 1000 fuel 1000 {
        if r % 2 == 0 {
            dxb_own(r);
            dxb_kid(r);
        } else {
            dxb_kid(r);
            dxb_own(r);
        }
        r = r + 1;
    }
    flush();
    exit(0);
    return 0;
}

// --- the expiring-nonce mark (node/pc_lg_nonce.tl's check_and_mark as state
// reads and writes, as drivers/node_state_disk.tl's d_nonce_op): ring[i] at
// keccak(i . 2), seen[h] at keccak(h . 1), the pointer at slot 3 ---------------
var dxb_nb: [u8; 384];
var dxb_na: [u8; 32] = "NONCE";

@span(p, 32) fn dxb_be(p: u64, v: u64) -> u64 {
    pf_zero(p, 32);
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + 24 + i, (v >> (8 * (7 - i))) & 255);
        i = i + 1;
    }
    return 0;
}

@span(p, 32) fn dxb_unbe(p: u64) -> u64 {
    let v = 0;
    let i = 24;
    while i < 32 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// keccak(a . b) into out (b a number, big-endian).
@span(a, 32, out, 32) fn dxb_nslot(a: u64, b: u64, out: u64) -> u64 {
    let k = mpt_sl(bufaddr(dxb_nb), 384, 320, 64);
    rlp_copy_from(k, 64, 0, a, 32, 0, 32);
    dxb_be(mpt_sl(k, 64, 32, 32), b);
    st_keccak256(k, 64, out);
    return 0;
}

fn dxb_nonce(t: u64) -> u64 {
    let b = bufaddr(dxb_nb);
    let n = mpt_sl(bufaddr(dxb_na), 32, 0, 20);
    let s3 = mpt_sl(b, 384, 0, 32);
    let v = mpt_sl(b, 384, 32, 32);
    let h = mpt_sl(b, 384, 64, 32);
    let ix = mpt_sl(b, 384, 96, 32);
    let rs = mpt_sl(b, 384, 128, 32);
    let sk = mpt_sl(b, 384, 160, 32);
    let old = mpt_sl(b, 384, 224, 32);
    let osk = mpt_sl(b, 384, 256, 32);
    let w = mpt_sl(b, 384, 288, 32);
    dxb_be(s3, 3);
    state_sload(n, s3, v);
    let p = dxb_unbe(v);
    pf_w64(h, 32, 0, dxb_rand());
    pf_w64(h, 32, 8, dxb_rand());
    pf_w64(h, 32, 16, dxb_rand());
    pf_w64(h, 32, 24, dxb_rand());
    dxb_nslot(h, 1, sk);
    // noted as a seen slot, as the handler's mark notes it
    d_seen_note(sk);
    state_sload(n, sk, w);
    // ring[p] and the seen slot of the hash it held
    dxb_be(ix, p);
    dxb_nslot(ix, 2, rs);
    state_sload(n, rs, old);
    if (pf_r64(old, 32, 0) | pf_r64(old, 32, 8) | pf_r64(old, 32, 16) | pf_r64(old, 32, 24)) != 0 {
        dxb_nslot(old, 1, osk);
        d_seen_note(osk);
        state_sload(n, osk, w);
        pf_zero(w, 32);
        state_sstore(n, osk, w);
    }
    state_sstore(n, rs, h);
    dxb_be(w, wadd(t, 1000));
    state_sstore(n, sk, w);
    dxb_be(w, wadd(p, 1));
    state_sstore(n, s3, w);
    return 0;
}
