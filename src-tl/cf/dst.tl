// The host DST (TEMPOFLARE.md, "The ABI in detail (host branch)"): the toy
// follower (src-tl/cf/toy.tl) on the simulated Cloudflare host
// (src-tl/cf/sim.tl), TigerBeetle's VOPR in shape (drivers/vopr.tl): a seed
// picks the follower's config and the host's fault options (swarm
// testing), the simulator runs a safety phase under faults, then a liveness
// phase (crashes, losses, errors and drops stop) in which the follower must
// reach the target and archive every block within a bound. Every commit and
// every step is checked. The file is @deterministic, so a seed replays byte
// for byte: the trace hash is a function of (seed, canary, build) alone.
//
//   cf_dst seed S [C]      one run of seed S (canary C, default 0): its line
//   cf_dst replay S [C]    the run twice in one process: the traces match
//   cf_dst swarm S K [C]   seeds S .. S + K - 1: one line per failing seed and
//                          a summary; exit 1 when C = 0 and a seed fails, or
//                          C > 0 and none does (the canary must be caught)
//
// The upstream serves <up>/block/<n> for 1 <= n <= target: 64..256 bytes
// that are a function of (seed, n); 404 past it.
//
// Checks (a failing check ends the run with its code):
//   1 the committed height went down
//   2 the committed height skipped or passed the target: a block page
//     1..h is missing or holds other bytes than the upstream's block
//   3 the committed hash is not the chain over blocks 1..h (a block applied
//     twice, out of order, or lost)
//   4 archived went down or past the height, or a block 1..a is not in R2
//     with its bytes once the step's actions ran
//   5 the core halted
//   6 an RPC reply (tf_status) disagrees with the committed pages, or a
//     committed RPC step sent no reply
//   7 liveness: not at the target with every block archived within LIVE_MS
//     of the liveness phase
//   8 the core trapped the host (a limit, a write after pg_sync, a
//     malformed action record)
//   9 tf_init refused the config
//  10 the sim's own capacity ran out (a sim bound, not the core's fault)
//
// Canaries (C, toy.tl's canary config): 1 no n == h+1 check, 2 the height
// in memory only, 3 no pg_sync, 4 R2 read-after-write relied on, 5 actions
// assumed to have run. Each must fail some seed of the gate's range.

const DS_NMAX = 256;
const DS_SAFETY_MS = 20000;
const DS_LIVE_MS = 60000;
const DS_STEPS = 2000000;

var ds_n: u64;                          // the target
var ds_w: u64;                          // the window
var ds_period: u64;                     // ms
var ds_canary: u64;
var ds_key: u64;                        // the upstream's content key
var ds_ref: [u64; 257];                 // the chain: hash after block n
var ds_blk: [u8; 512];                  // a block
@range(512) var ds_bn: u64;
var ds_h: u64;                          // the last committed height seen
var ds_a: u64;                          // ... archived
var ds_x: u64;                          // ... hash
var ds_fail: u64;
var ds_fail_t: u64;
var ds_live: u64;
var ds_live_t: u64;
var ds_rpc_id: u64;
var ds_ok_replies: u64;
var ds_exp: [u8; 256];                  // an expected reply
@range(256) var ds_en: u64;

var ds_s_up: [u8; 9] = "http://up";
var ds_s_block: [u8; 7] = "/block/";
var ds_s_rpcb: [u8; 17] = "rpc/tf_getBlock/[";

@total fn ds_failed(code: u64) -> u64 {
    if ds_fail == 0 {
        ds_fail = code;
        ds_fail_t = cs_now;
    }
    return 0;
}

// ---- the upstream ----

@total fn ds_mix(x: u64) -> u64 {
    let z = wmul(x ^ (x >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// Block n into ds_blk: 64..256 bytes from (key, n).
@total fn ds_gen(n: u64) -> u64 {
    let s = ds_mix(ds_key ^ wmul(n, 0x9e3779b97f4a7c15));
    let m = 64 + s % 193;
    let i = 0;
    let w = 0;
    while i < m && i < 512 fuel 512 {
        if i % 8 == 0 {
            w = ds_mix(wadd(s, i));
        }
        ds_blk[i] = (w >> (8 * (i % 8))) & 255;
        i = i + 1;
    }
    ds_bn = m;
    return m;
}

// The block number a queued FETCH's url (cs_k) names, CS_NONE when it is
// not http://up/block/<n>.
@total fn ds_url_n() -> u64 {
    let n = cs_kn;
    if n < 17 || n > 36 {
        return CS_NONE;
    }
    let i = 0;
    while i < 9 fuel 9 {
        if cs_k[i] != ds_s_up[i] {
            return CS_NONE;
        }
        i = i + 1;
    }
    i = 0;
    while i < 7 fuel 7 {
        if cs_k[9 + i] != ds_s_block[i] {
            return CS_NONE;
        }
        i = i + 1;
    }
    let v = 0;
    let j = 16;
    while j < n && j < CS_KCAP fuel CS_KCAP {
        let c = cs_k[j];
        if c < '0' || c > '9' {
            return CS_NONE;
        }
        v = wadd(wmul(v, 10), c - '0');
        j = j + 1;
    }
    return v;
}

fn cs_up_status(q: u64) -> u64 {
    cs_qname(q);
    let n = ds_url_n();
    if n == 0 || n > ds_n {
        return 404;
    }
    return 200;
}

fn cs_up_body(q: u64, off: u64) -> u64 {
    cs_qname(q);
    let n = ds_url_n();
    if n == 0 || n > ds_n {
        return 0;
    }
    let m = ds_gen(n);
    let i = 0;
    while i < m && i < 512 fuel 512 {
        tf_in_set8(wadd(off, i), ds_blk[i]);
        i = i + 1;
    }
    return m;
}

// ---- config and RPC ----

var ds_cfg: [u8; 128];
@range(128) var ds_cn: u64;

@total fn ds_c8(c: u64) -> u64 {
    if ds_cn < 128 {
        ds_cfg[ds_cn] = c & 255;
        ds_cn = ds_cn + 1;
    }
    return 0;
}

@total fn ds_cdec(v: u64) -> u64 {
    let d = 1;
    let k = 0;
    while d <= v / 10 && k < 19 fuel 19 {
        d = d * 10;
        k = k + 1;
    }
    k = 0;
    while d > 0 && k < 20 fuel 20 {
        ds_c8('0' + (v / d) % 10);
        d = d / 10;
        k = k + 1;
    }
    return 0;
}

var ds_s_cfg: [u8; 64] = "target=\0window=\0period_ms=\0canary=\0up=http://up\0";

// Word w of ds_s_cfg (NUL-separated) into the config.
@total fn ds_cw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 64 fuel 64 {
        if ds_s_cfg[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 64 && ds_s_cfg[i] != 0 fuel 64 {
        ds_c8(ds_s_cfg[i]);
        i = i + 1;
    }
    return 0;
}

fn cs_cfg_write() -> u64 {
    ds_cn = 0;
    ds_cw(0);
    ds_cdec(ds_n);
    ds_c8(10);
    ds_cw(1);
    ds_cdec(ds_w);
    ds_c8(10);
    ds_cw(2);
    ds_cdec(ds_period);
    ds_c8(10);
    ds_cw(3);
    ds_cdec(ds_canary);
    ds_c8(10);
    ds_cw(4);
    ds_c8(10);
    let n = ds_cn;
    let i = 0;
    while i < n && i < 128 fuel 128 {
        tf_in_set8(i, ds_cfg[i]);
        i = i + 1;
    }
    return n;
}

var ds_s_req: [u8; 64] = "{\"jsonrpc\":\"2.0\",\"id\":\0,\"method\":\"tf_status\",\"params\":[]}\0";
var ds_s_rep: [u8; 96] = "{\"jsonrpc\":\"2.0\",\"id\":\0,\"result\":{\"height\":\"\0\",\"hash\":\"\0\",\"archived\":\"\0\"}}\0";

// Word w of a NUL-separated text into ds_exp.
@total fn ds_ew(w: u64, rep: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 96 fuel 96 {
        if (rep == 1 && ds_s_rep[i] == 0) || (rep == 0 && i < 64 && ds_s_req[i] == 0) {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 96 fuel 96 {
        let c = 0;
        if rep == 1 {
            c = ds_s_rep[i];
        } else if i < 64 {
            c = ds_s_req[i];
        }
        if c == 0 {
            return 0;
        }
        ds_e8(c);
        i = i + 1;
    }
    return 0;
}

@total fn ds_e8(c: u64) -> u64 {
    if ds_en < 256 {
        ds_exp[ds_en] = c & 255;
        ds_en = ds_en + 1;
    }
    return 0;
}

@total fn ds_edec(v: u64) -> u64 {
    let d = 1;
    let k = 0;
    while d <= v / 10 && k < 19 fuel 19 {
        d = d * 10;
        k = k + 1;
    }
    k = 0;
    while d > 0 && k < 20 fuel 20 {
        ds_e8('0' + (v / d) % 10);
        d = d / 10;
        k = k + 1;
    }
    return 0;
}

// 0x and v in lowercase hex without leading zeros.
@total fn ds_ehex(v: u64) -> u64 {
    ds_e8('0');
    ds_e8('x');
    let sh = 64;
    let lead = 1;
    while sh >= 4 fuel 16 {
        sh = sh - 4;
        let d = (v >> sh) & 15;
        if d != 0 || sh == 0 {
            lead = 0;
        }
        if lead == 0 {
            if d < 10 {
                ds_e8('0' + d);
            } else {
                ds_e8('a' + d - 10);
            }
        }
    }
    return 0;
}

fn cs_rpc_body() -> u64 {
    ds_rpc_id = wadd(ds_rpc_id, 1);
    ds_en = 0;
    ds_ew(0, 0);
    ds_edec(ds_rpc_id);
    ds_ew(1, 0);
    let n = ds_en;
    let i = 0;
    while i < n && i < 256 fuel 256 {
        tf_in_set8(i, ds_exp[i]);
        i = i + 1;
    }
    return n;
}

// ---- checks ----

// The committed meta value c (h, x or a), 0 when absent.
@total fn ds_meta(c: u64) -> u64 {
    cs_k[0] = c & 255;
    cs_kn = 1;
    let v = cs_get_u64(TF_T_META);
    if v == CS_NONE {
        return 0;
    }
    return v;
}

// 1 when the committed page of block n holds the upstream's block n.
@total fn ds_block_ok(n: u64) -> u64 {
    tf_put_le64(bufaddr(cs_k), n);
    cs_kn = 8;
    let c = cs_find(TF_T_BLOCK);
    ds_gen(n);
    return ds_cell_is_blk(c);
}

// 1 when store cell c holds ds_blk's bytes.
@total fn ds_cell_is_blk(c: u64) -> u64 {
    let m = ds_bn;
    if c >= CS_SLOTS || cs_vlen(c) != m {
        return 0;
    }
    let i = 0;
    while i < m && i < 512 fuel 512 {
        if cs_vbyte(c, i) != ds_blk[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// 1 when R2 holds block n's bytes under rpc/tf_getBlock/[n] (visible yet
// or not: the put happened).
@total fn ds_r2_ok(n: u64) -> u64 {
    let i = 0;
    while i < 17 fuel 17 {
        cs_k[i] = ds_s_rpcb[i];
        i = i + 1;
    }
    let k = 17;
    let d = 1;
    let j = 0;
    while d <= n / 10 && j < 19 fuel 19 {
        d = d * 10;
        j = j + 1;
    }
    j = 0;
    while d > 0 && k < 63 && j < 20 fuel 20 {
        cs_k[k] = '0' + (n / d) % 10;
        k = k + 1;
        d = d / 10;
        j = j + 1;
    }
    cs_k[k % 64] = ']';
    cs_kn = (k + 1) % 64;
    let c = cs_find(CS_R2);
    ds_gen(n);
    return ds_cell_is_blk(c);
}

fn cs_committed() -> u64 {
    let h = ds_meta('h');
    let x = ds_meta('x');
    let a = ds_meta('a');
    if h < ds_h {
        ds_failed(1);
        return 0;
    }
    if h > ds_n || h > DS_NMAX {
        ds_failed(2);
        return 0;
    }
    let n = wadd(ds_h, 1);
    let k = 0;
    while n <= h && k < DS_NMAX fuel DS_NMAX {
        if ds_block_ok(n) == 0 {
            ds_failed(2);
            return 0;
        }
        n = n + 1;
        k = k + 1;
    }
    if x != ds_ref[h] && h != 0 {
        ds_failed(3);
        return 0;
    }
    if a < ds_a || a > h {
        ds_failed(4);
        return 0;
    }
    ds_h = h;
    ds_x = x;
    return 0;
}

// After a step's actions: archived blocks are in R2, and the core never
// halted or trapped the host.
fn cs_settled() -> u64 {
    if cs_n_halt != 0 {
        ds_failed(5);
    }
    if cs_n_trap != 0 {
        ds_failed(8);
    }
    let a = ds_meta('a');
    if a > ds_h || a > DS_NMAX {
        ds_failed(4);
        return 0;
    }
    let n = wadd(ds_a, 1);
    let k = 0;
    while n <= a && k < DS_NMAX fuel DS_NMAX {
        if ds_r2_ok(n) == 0 {
            ds_failed(4);
            return 0;
        }
        n = n + 1;
        k = k + 1;
    }
    ds_a = a;
    return 0;
}

fn cs_reply(off: u64, n: u64) -> u64 {
    if n == TF_NONE {
        ds_failed(6);
        return 0;
    }
    ds_en = 0;
    ds_ew(0, 1);
    ds_edec(ds_rpc_id);
    ds_ew(1, 1);
    ds_ehex(ds_meta('h'));
    ds_ew(2, 1);
    ds_ehex(ds_meta('x'));
    ds_ew(3, 1);
    ds_ehex(ds_meta('a'));
    ds_ew(4, 1);
    let m = ds_en;
    if n != m {
        ds_failed(6);
        return 0;
    }
    let i = 0;
    while i < m && i < 256 fuel 256 {
        if tf_out8(wadd(off, i)) != ds_exp[i] {
            ds_failed(6);
            return 0;
        }
        i = i + 1;
    }
    ds_ok_replies = wadd(ds_ok_replies, 1);
    return 0;
}

// ---- a run ----

// Swarm options: each fault class on with a chance, at a seeded rate.
@total fn ds_options() -> u64 {
    ds_n = cs_range(16, 200);
    ds_w = cs_range(1, 8);
    ds_period = cs_range(20, 400);
    cs_o_crash_pre = 0;
    cs_o_crash_act = 0;
    cs_o_loss = 0;
    cs_o_err = 0;
    cs_o_dup = 0;
    cs_o_drop = 0;
    if cs_below(4) != 0 {
        cs_o_crash_pre = cs_range(1000, 80000);
    }
    if cs_below(4) != 0 {
        cs_o_crash_act = cs_range(1000, 80000);
    }
    if cs_below(2) == 0 {
        cs_o_loss = cs_range(1000, 200000);
    }
    if cs_below(2) == 0 {
        cs_o_err = cs_range(1000, 200000);
    }
    if cs_below(4) != 0 {
        cs_o_dup = cs_range(1000, 300000);
    }
    if cs_below(2) == 0 {
        cs_o_drop = cs_range(100000, 1000000);
    }
    cs_o_dmin = cs_range(0, 20);
    cs_o_dmean = cs_range(cs_o_dmin, 150);
    cs_o_lag = 0;
    if cs_below(4) != 0 {
        cs_o_lag = cs_range(1, 3000);
    }
    cs_o_late = cs_range(0, 500);
    cs_o_rpc = 0;
    if cs_below(4) != 0 {
        cs_o_rpc = cs_range(50, 2000);
    }
    return 0;
}

@total fn ds_done() -> u64 {
    return ds_h == ds_n && ds_a == ds_n && ds_x == ds_ref[ds_n % 257];
}

fn ds_run(seed: u64, canary: u64) -> u64 {
    cs_reset(seed);
    ds_canary = canary;
    ds_key = ds_mix(seed ^ 0x5bd1e9955bd1e995);
    ds_options();
    ds_ref[0] = TY_FNV_OFF;
    let n = 1;
    while n <= ds_n && n < 257 fuel 256 {
        let m = ds_gen(n);
        ds_ref[n] = ty_fnv(ds_ref[n - 1], bufaddr(ds_blk), m);
        n = n + 1;
    }
    ds_h = 0;
    ds_a = 0;
    ds_x = 0;
    ds_fail = 0;
    ds_fail_t = 0;
    ds_live = 0;
    ds_live_t = 0;
    ds_rpc_id = 0;
    ds_ok_replies = 0;
    let s = 0;
    while s < DS_STEPS fuel DS_STEPS {
        s = s + 1;
        if ds_fail != 0 {
            break;
        }
        if cs_cap == 1 {
            ds_failed(10);
            break;
        }
        if ds_done() == 1 {
            break;
        }
        if ds_live == 0 && cs_now >= wmul(DS_SAFETY_MS, CS_MS) {
            cs_heal();
            ds_live = 1;
            ds_live_t = cs_now;
        }
        if ds_live == 1 && cs_now >= wadd(ds_live_t, wmul(DS_LIVE_MS, CS_MS)) {
            ds_failed(7);
            break;
        }
        if cs_next() != 0 {
            ds_failed(9);
            break;
        }
    }
    if ds_fail == 0 && ds_done() == 0 {
        ds_failed(7);
    }
    return ds_fail;
}

// ---- output ----

var dt_txt: [u8; 256] = "cf_dst seed=\0 canary=\0 steps=\0 time_ms=\0 target=\0 window=\0 height=\0 archived=\0 commits=\0 rollbacks=\0 nosync=\0 crashes=\0 lost=\0 err=\0 dup=\0 absent=\0 replies=\0 trace=\0 result=\0ok\0fail \0";

@total fn ds_w8(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 256 fuel 256 {
        if dt_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 256 && dt_txt[i] != 0 fuel 256 {
        put(dt_txt[i]);
        i = i + 1;
    }
    return 0;
}

@total fn ds_kv(w: u64, v: u64) -> u64 {
    ds_w8(w);
    put_num(v);
    return 0;
}

@total fn ds_hex(v: u64) -> u64 {
    let sh = 64;
    while sh >= 4 fuel 16 {
        sh = sh - 4;
        let d = (v >> sh) & 15;
        if d < 10 {
            put('0' + d);
        } else {
            put('a' + d - 10);
        }
    }
    return 0;
}

@total fn ds_line(seed: u64, canary: u64) -> u64 {
    ds_kv(0, seed);
    ds_kv(1, canary);
    ds_kv(2, cs_n_steps);
    ds_kv(3, cs_now / CS_MS);
    ds_kv(4, ds_n);
    ds_kv(5, ds_w);
    ds_kv(6, ds_h);
    ds_kv(7, ds_a);
    ds_kv(8, cs_n_commit);
    ds_kv(9, cs_n_roll);
    ds_kv(10, cs_n_nosync);
    ds_kv(11, cs_n_crash);
    ds_kv(12, cs_n_lost);
    ds_kv(13, cs_n_err);
    ds_kv(14, cs_n_dup);
    ds_kv(15, cs_n_absent);
    ds_kv(16, ds_ok_replies);
    ds_w8(17);
    ds_hex(cs_hash);
    ds_w8(18);
    if ds_fail == 0 {
        ds_w8(19);
    } else {
        ds_w8(20);
        put_num(ds_fail);
    }
    put(10);
    return 0;
}

// ---- arguments (the world's env) ----

world cf_dst_env { env: ds_arg, ds_word; }

fn ds_arg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let p = sys_argv(i);
    let n = sys_n;
    let v = 0;
    let k = 0;
    while k < n && k < 4096 fuel 4096 {
        v = wadd(wmul(v, 10), wsub(load8(p + k), '0'));
        k = k + 1;
    }
    return v;
}

// The first letter of argument 1 (s seed, r replay, w swarm).
fn ds_word() -> u64 {
    if argc() < 2 {
        return 's';
    }
    let p = sys_argv(1);
    if load8(p) == 's' && load8(p + 1) == 'w' {
        return 'w';
    }
    return load8(p);
}

var ds_sw: [u8; 192] = "cf_dst swarm seeds=\0 canary=\0 failed=\0 first=\0replay mismatch\n\0replay ok \0 steps=\0 commits=\0 rollbacks=\0 nosync=\0 crashes=\0 lost=\0 err=\0 dup=\0 absent=\0 replies=\0 boots=\0 over=\0";

@total fn ds_sw8(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 192 fuel 192 {
        if ds_sw[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 192 && ds_sw[i] != 0 fuel 192 {
        put(ds_sw[i]);
        i = i + 1;
    }
    return 0;
}

// Totals over a swarm's runs: what the faults did, summed.
var ds_tot: [u64; 12];

@total fn ds_tot_add() -> u64 {
    ds_tot[0] = wadd(ds_tot[0], cs_n_steps);
    ds_tot[1] = wadd(ds_tot[1], cs_n_commit);
    ds_tot[2] = wadd(ds_tot[2], cs_n_roll);
    ds_tot[3] = wadd(ds_tot[3], cs_n_nosync);
    ds_tot[4] = wadd(ds_tot[4], cs_n_crash);
    ds_tot[5] = wadd(ds_tot[5], cs_n_lost);
    ds_tot[6] = wadd(ds_tot[6], cs_n_err);
    ds_tot[7] = wadd(ds_tot[7], cs_n_dup);
    ds_tot[8] = wadd(ds_tot[8], cs_n_absent);
    ds_tot[9] = wadd(ds_tot[9], ds_ok_replies);
    ds_tot[10] = wadd(ds_tot[10], cs_n_boot);
    ds_tot[11] = wadd(ds_tot[11], cs_n_over);
    return 0;
}

@total fn ds_tot_put() -> u64 {
    let i = 0;
    while i < 12 fuel 12 {
        ds_sw8(6 + i);
        put_num(ds_tot[i]);
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    let w = ds_word();
    let seed = ds_arg(2, 1);
    if w == 'w' {
        let cnt = ds_arg(3, 10);
        let canary = ds_arg(4, 0);
        let failed = 0;
        let first = CS_NONE;
        let s = 0;
        while s < cnt && s < 1048576 fuel 1048576 {
            let fr = ds_run(wadd(seed, s), canary);
            ds_tot_add();
            if fr != 0 {
                failed = wadd(failed, 1);
                if first == CS_NONE {
                    first = wadd(seed, s);
                }
                ds_line(wadd(seed, s), canary);
                flush();
            }
            s = s + 1;
        }
        ds_sw8(0);
        put_num(cnt);
        ds_sw8(1);
        put_num(canary);
        ds_sw8(2);
        put_num(failed);
        if first != CS_NONE {
            ds_sw8(3);
            put_num(first);
        }
        ds_tot_put();
        put(10);
        flush();
        if canary == 0 && failed != 0 {
            return 1;
        }
        if canary != 0 && failed == 0 {
            return 1;
        }
        return 0;
    }
    let canary = ds_arg(3, 0);
    let r = ds_run(seed, canary);
    if w == 'r' {
        let h1 = cs_hash;
        let st1 = cs_n_steps;
        ds_line(seed, canary);
        let r2 = ds_run(seed, canary);
        ds_line(seed, canary);
        if h1 != cs_hash || st1 != cs_n_steps || r2 != r {
            ds_sw8(4);
            flush();
            return 1;
        }
        ds_sw8(5);
        ds_hex(h1);
        put(10);
        flush();
        return 0;
    }
    ds_line(seed, canary);
    flush();
    if r != 0 {
        return 1;
    }
    return 0;
}

@deterministic;
