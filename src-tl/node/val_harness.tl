// What a benchmark harness (tempoxyz/tempo-multi-region-benchmark and its
// load generator, tempoxyz/txgen) asks of a validator beside the JSON-RPC
// itself (node/val_rpc.tl): the RPC's bind address and a second port, the
// development faucet behind tempo_fundAddress, clearing the pool, and
// Prometheus text endpoints. Node input lines (node/val_glue.tl):
//
//   H <port> <ring bytes, 0 the default> <a.b.c.d>
//       the address the RPC binds (default 127.0.0.1; 0.0.0.0 for every
//       interface), read by vh_addr after H's port and ring
//   J <port>
//       a second listener on H's address serving the same JSON-RPC
//       (HTTP, and WebSocket by upgrade): a node's --ws.port beside its
//       --http.port. After H.
//   Q <secret, 32 bytes hex> <amount, decimal or 0x hex> <token> [<token> ...]
//       tempo_fundAddress(address), as the Rust node's --faucet.enabled
//       with --faucet.private-key, --faucet.amount and --faucet.address
//       (crates/faucet): one Tempo transaction (0x76) from the secret's
//       address, calling each token's TIP-20 mint(address, amount) in the
//       order given, with an expiring nonce (nonce key 2^256-1, nonce 0,
//       valid before now + 25 s), pathUSD as fee token, priority fee 1,
//       max fee 2 base fee + 1 and 313,256 gas per call (what alloy's
//       fillers give the Rust faucet's). It enters this node's pool as
//       eth_sendRawTransaction's would (so it gossips and is built); the
//       answer is the array of its hash. At most 16 tokens (the Rust
//       faucet's one transaction per 32).
//   X <a.b.c.d>:<port>, Y <a.b.c.d>:<port>
//       Prometheus text on every path of that address: the execution
//       metrics (--metrics) and the consensus ones
//       (--consensus.metrics-address). Both serve the same text, from a
//       forked process reading the counters node_finalized keeps (vh_fin)
//       through a pipe (it exits when the pipe ends): reth_sync_checkpoint{stage="Finish"} and
//       {stage="Execution"} (the last finalized height),
//       tempo_consensus_finalized_blocks_total and
//       tempo_consensus_finalized_blocks_proposed_by_self_total (finalized
//       blocks whose view this validator led), as txgen's warm-up reads
//       them (a name ending in the suffix).
//
// Methods (vh_method, through node/val_rpc.tl pl_sink_more, which does
// their pool part): tempo_fundAddress, debug_clearTxpool (every pool entry
// removed, the block builder's copy too; null, as reth), admin_clearTxpool
// (the same; how many were removed) and web3_clientVersion
// ("tempolang/v0.1.0").
//
// Syscalls, all typed (docs/ARCHITECTURE.md "Typed syscalls"): socket 41,
// setsockopt 54, bind 49, listen 50, accept 43, poll 7, read 0, write 1,
// close 3, pipe2 293, fork 57, clock_gettime 228. Names vh_.

@deterministic;

var vh_k_fund: [u8; 24] = "tempo_fundAddress";
var vh_k_dclr: [u8; 24] = "debug_clearTxpool";
var vh_k_aclr: [u8; 24] = "admin_clearTxpool";
var vh_k_cver: [u8; 24] = "web3_clientVersion";
var vh_cver: [u8; 24] = "tempolang/v0.1.0";
var vh_e_addr: [u8; 24] = "invalid address";
var vh_e_sign: [u8; 24] = "faucet signing failed";
var vh_m_ok: [u8; 8] = " ok";
var vh_m_fail: [u8; 8] = " failed";
var vh_m_node: [u8; 16] = "node: ";
var vh_m_ws: [u8; 16] = "rpc2 ";
var vh_m_fct: [u8; 16] = "faucet ";
var vh_m_met: [u8; 16] = "metrics ";

// ---- the node input line --------------------------------------------------

// The byte k past ip, 256 past the input's end.
fn vh_at(k: u64) -> u64 {
    let n = in_len;
    if n > IN_CAP {
        exit(5);
    }
    let p = ip;
    if p >= n || k >= n - p || k >= IN_CAP {
        return 256;
    }
    let q = p + k;
    if q >= IN_CAP {
        return 256;
    }
    return inb[q];
}

// Past the byte at ip (not past the input's end).
fn vh_adv() -> u64 {
    let p = ip;
    if p < in_len && p < IN_CAP {
        ip = p + 1;
    }
    return 0;
}

// Spaces and tabs at ip, not the line's end.
fn vh_sp() -> u64 {
    let c = vh_at(0);
    let it = 0;
    while it < IN_CAP && (c == ' ' || c == 9) fuel IN_CAP {
        vh_adv();
        c = vh_at(0);
        it = it + 1;
    }
    return 0;
}

// A dotted IPv4 address at ip (after spaces): a << 24 | ... | d; 1 << 40
// when there is none or it is malformed.
fn vh_ipv4() -> u64 {
    vh_sp();
    let a = 0;
    let k = 0;
    while k < 4 fuel 4 {
        let v = 0;
        let d = 0;
        while d < 4 fuel 4 {
            let c = vh_at(0);
            if c < '0' || c > '9' || v > 255 {
                break;
            }
            v = v * 10 + (c - '0');
            vh_adv();
            d = d + 1;
        }
        if d == 0 || v > 255 {
            return 1 << 40;
        }
        a = (a << 8) | v;
        k = k + 1;
        if k < 4 {
            if vh_at(0) != '.' {
                return 1 << 40;
            }
            vh_adv();
        }
    }
    return a;
}

// After H's port and ring: the optional bind address.
fn vh_addr() -> u64 {
    vh_sp();
    let c = vh_at(0);
    if c < '0' || c > '9' {
        return 0;
    }
    let a = vh_ipv4();
    if a < (1 << 32) {
        rh_addr = a | (1 << 32);
    }
    return 0;
}

// An n-byte message array printed up to its NUL (at most 4096 bytes).
@span(s, n) fn vga_puts(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4096 && load8(s + i) != 0 fuel 4096 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

// (node/val_glue.tl prints with it too; the RPC-only build has no val_glue.)

// "node: <what> <n>" without its end (vh_ok).
@span(what, 16) fn vh_say(what: u64, n: u64) -> u64 {
    vga_puts(bufaddr(vh_m_node), 16);
    vga_puts(what, 16);
    put_num(n);
    return 0;
}

// " ok" or " failed" (ok 0 or not), and the line's end.
fn vh_ok(ok: u64) -> u64 {
    if ok == 0 {
        vga_puts(bufaddr(vh_m_ok), 8);
    } else {
        vga_puts(bufaddr(vh_m_fail), 8);
    }
    put(10);
    flush();
    return 0;
}

// The faucet (Q)
var vh_fon: u64;
var vh_key: [u8; 32];
var vh_amt: [u8; 32];
const VH_TOK = 16;
var vh_tok: [u8; 320];
var vh_ntok: u64;
var vh_tmp: [u8; 64];

// Metrics (X, Y): listening fds + 1
var vh_mfd: [u64; 2];
var vh_sa: [u8; 16];
var vh_one: [u8; 8];

// The benchmark harness's world seam (tl0c/det.tl): the metrics listeners, the counters pipe's write and its read in the metrics process.
world val_harness_os { net: vh_listen, vh_drain; out: vh_fin; }
fn vh_listen(a: u64, port: u64) -> u64 {
    let fd = syscall6(41, 2, 1, 0, 0, 0, 0);
    if fd > 4294967295 {
        return 0;
    }
    vh_one[0] = 1;
    syscall6(54, fd, 1, 2, bufaddr(vh_one), 4, 0);
    let i = 0;
    while i < 16 fuel 16 {
        vh_sa[i] = 0;
        i = i + 1;
    }
    vh_sa[0] = 2;
    vh_sa[2] = (port >> 8) & 255;
    vh_sa[3] = port & 255;
    vh_sa[4] = (a >> 24) & 255;
    vh_sa[5] = (a >> 16) & 255;
    vh_sa[6] = (a >> 8) & 255;
    vh_sa[7] = a & 255;
    if syscall6(49, fd, bufaddr(vh_sa), 16, 0, 0, 0) != 0 || syscall6(50, fd, 128, 0, 0, 0, 0) != 0 {
        syscall6(3, fd, 0, 0, 0, 0, 0);
        return 0;
    }
    return fd + 1;
}

// Q's amount (decimal or 0x hex) into vh_amt, then its tokens.
fn vh_fund_line() -> u64 {
    get_hex(bufaddr(vh_key), 32);
    vh_sp();
    let i = 0;
    while i < 32 fuel 32 {
        vh_amt[i] = 0;
        i = i + 1;
    }
    if vh_at(0) == '0' && vh_at(1) == 'x' {
        let n = get_hex(bufaddr(vh_tmp), 32);
        if n > 32 {
            n = 32;
        }
        let o = 32 - n;
        let j = 0;
        while j < n fuel 32 {
            let d = o + j;
            if d < 32 && j < 64 {
                vh_amt[d] = vh_tmp[j];
            }
            j = j + 1;
        }
    } else {
        let v = get_dec();
        let j = 0;
        while j < 8 fuel 8 {
            vh_amt[31 - j] = (v >> (8 * j)) & 255;
            j = j + 1;
        }
    }
    let t = 0;
    vh_sp();
    let c = vh_at(0);
    let it = 0;
    while it < 64 && c != 256 && c != 10 && t < VH_TOK fuel 64 {
        it = it + 1;
        if get_hex(bufaddr(vh_tok) + 20 * t, 20) == 20 {
            t = t + 1;
        }
        vh_sp();
        c = vh_at(0);
    }
    vh_ntok = t;
    vh_fon = 1;
    vh_say(bufaddr(vh_m_fct), t);
    put(10);
    flush();
    return 0;
}

// One of the lines above (its tag read); prints a node: line for each.
// For J, its port (65536 when none), which node/val_glue.tl listens on
// and ends the line with vh_ok.
fn vh_line(tag: u64) -> u64 {
    let ret = 0;
    if tag == 'J' {
        let port = get_dec();
        vh_say(bufaddr(vh_m_ws), port);
        ret = 65536;
        if port < 65536 {
            ret = port;
        }
    } else if tag == 'Q' {
        vh_fund_line();
    } else if tag == 'X' || tag == 'Y' {
        let a = vh_ipv4();
        let port = 0;
        if a < (1 << 32) && vh_at(0) == ':' {
            vh_adv();
            port = get_dec();
        }
        let k = 0;
        if tag == 'Y' {
            k = 1;
        }
        vga_puts(bufaddr(vh_m_node), 16);
        vga_puts(bufaddr(vh_m_met), 16);
        put(tag);
        put(' ');
        put_num(port);
        if port != 0 && port < 65536 && vh_mfd[k] == 0 {
            vh_mfd[k] = vh_listen(a, port);
        }
        vh_ok(vh_mfd[k] == 0);
    }
    skip_line();
    return ret;
}

// ---- metrics --------------------------------------------------------------

// What node_finalized counts: [0] the last finalized height, [1] finalized
// blocks, [2] finalized blocks whose view this validator led; each change
// written, 32 bytes, to a nonblocking pipe (vh_wfd, fd + 1, 0 when no
// metrics) that the metrics process drains into its own copy. A write the
// pipe has no room for is dropped; the next one carries the counts.
var vh_ct: [u64; 4];
var vh_wb: [u8; 32];
var vh_wfd: u64;
var vh_rfd: u64;
var vh_pp: [u8; 8];

// node_finalized (node/val_glue.tl), after the commit: height, and whether
// this validator led the view.
fn vh_fin(height: BlockNum, led: u64) -> u64 {
    if vh_wfd == 0 {
        return 0;
    }
    vh_ct[0] = height;
    vh_ct[1] = wadd(vh_ct[1], 1);
    if led == 1 {
        vh_ct[2] = wadd(vh_ct[2], 1);
    }
    let k = 0;
    while k < 4 fuel 4 {
        span_st64(bufaddr(vh_wb), 4, k, vh_ct[k]);
        k = k + 1;
    }
    syscall6(1, wsub(vh_wfd, 1), bufaddr(vh_wb), 32, 0, 0, 0);
    return 0;
}

// The response: its head in vh_rs[0, VH_BODY), its body from VH_BODY.
const VH_RS = 4096;
const VH_BODY = 1024;
var vh_rs: [u8; VH_RS];
var vh_mn: u64;        // where the next byte goes
var vh_me: u64;        // the end of the part being built
var vh_dg: [u8; 24];
var vh_rq: [u8; 4096];  // the request, read and dropped
var vh_rb: [u8; 4096];  // counts read from the pipe
var vh_pf: [u8; 24];
var vh_tv: [u8; 16];

fn vh_b(c: u64) -> u64 {
    let p = vh_mn;
    if p < vh_me && p < VH_RS {
        vh_rs[p] = c & 255;
        vh_mn = p + 1;
    }
    return 0;
}

@span(s, n) fn vh_s(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 128 && load8(s + i) != 0 fuel 128 {
        vh_b(load8(s + i));
        i = i + 1;
    }
    return 0;
}

fn vh_num(v: u64) -> u64 {
    if v == 0 {
        return vh_b('0');
    }
    let x = v;
    let n = 0;
    while x > 0 && n < 24 fuel 24 {
        vh_dg[n] = '0' + x % 10;
        x = x / 10;
        n = n + 1;
    }
    while n > 0 && n <= 24 fuel 24 {
        n = n - 1;
        vh_b(vh_dg[n]);
    }
    return 0;
}

var vh_l_ckp: [u8; 32] = "reth_sync_checkpoint{stage=";
var vh_l_fin: [u8; 8] = "Finish";
var vh_l_exe: [u8; 16] = "Execution";
var vh_l_fbt: [u8; 48] = "tempo_consensus_finalized_blocks_total ";
var vh_l_pbs: [u8; 64] = "tempo_consensus_finalized_blocks_proposed_by_self_total ";
var vh_l_tc: [u8; 16] = "# TYPE ";
var vh_l_gauge: [u8; 8] = " gauge";
var vh_l_ctr: [u8; 16] = " counter";
var vh_l_h1: [u8; 48] = "HTTP/1.1 200 OK";
var vh_l_h2: [u8; 64] = "Content-Type: text/plain; version=0.0.4";
var vh_l_h3: [u8; 24] = "Content-Length: ";
var vh_l_h4: [u8; 24] = "Connection: close";

fn vh_crlf() -> u64 {
    vh_b(13);
    return vh_b(10);
}

@span(stage, sn) fn vh_ckp(stage: u64, sn: u64, h: u64) -> u64 {
    vh_s(bufaddr(vh_l_ckp), 32);
    vh_b('"');
    vh_s(stage, sn);
    vh_b('"');
    vh_b('}');
    vh_b(' ');
    vh_num(h);
    return vh_b(10);
}

// The body from VH_BODY, then the head before it, then the body moved up
// to the head's end: the response at vh_rs (its length returned).
fn vh_resp() -> u64 {
    vh_mn = VH_BODY;
    vh_me = VH_RS - 96;
    let h = vh_ct[0];
    vh_s(bufaddr(vh_l_tc), 16);
    vh_s(bufaddr(vh_l_ckp), 20);
    vh_s(bufaddr(vh_l_gauge), 8);
    vh_b(10);
    vh_ckp(bufaddr(vh_l_fin), 8, h);
    vh_ckp(bufaddr(vh_l_exe), 16, h);
    vh_s(bufaddr(vh_l_tc), 16);
    vh_s(bufaddr(vh_l_fbt), 38);
    vh_s(bufaddr(vh_l_ctr), 16);
    vh_b(10);
    vh_s(bufaddr(vh_l_fbt), 48);
    vh_num(vh_ct[1]);
    vh_b(10);
    vh_s(bufaddr(vh_l_tc), 16);
    vh_s(bufaddr(vh_l_pbs), 55);
    vh_s(bufaddr(vh_l_ctr), 16);
    vh_b(10);
    vh_s(bufaddr(vh_l_pbs), 64);
    vh_num(vh_ct[2]);
    vh_b(10);
    let e = vh_mn;
    if e < VH_BODY || e > VH_RS {
        exit(5);
    }
    let bn = e - VH_BODY;
    vh_mn = 0;
    vh_me = VH_BODY;
    vh_s(bufaddr(vh_l_h1), 48);
    vh_crlf();
    vh_s(bufaddr(vh_l_h2), 64);
    vh_crlf();
    vh_s(bufaddr(vh_l_h3), 24);
    vh_num(bn);
    vh_crlf();
    vh_s(bufaddr(vh_l_h4), 24);
    vh_crlf();
    vh_crlf();
    let hn = vh_mn;
    if hn > VH_BODY {
        exit(5);
    }
    let i = 0;
    while i < bn fuel VH_RS {
        if hn + i < VH_RS && VH_BODY + i < VH_RS {
            vh_rs[hn + i] = vh_rs[VH_BODY + i];
        }
        i = i + 1;
    }
    return hn + bn;
}

// The latest counts the pipe holds into vh_ct; 1 at its end (every writer
// gone: the validator exited).
fn vh_drain() -> u64 {
    let r = syscall6(0, wsub(vh_rfd, 1), bufaddr(vh_rb), 4096, 0, 0, 0);
    if r == 0 {
        return 1;
    }
    if r >= 32 && r <= 4096 {
        let q = (r / 32 - 1) * 4;
        if q <= 508 {
            vh_ct[0] = span_ld64(bufaddr(vh_rb), 512, q);
            vh_ct[1] = span_ld64(bufaddr(vh_rb), 512, q + 1);
            vh_ct[2] = span_ld64(bufaddr(vh_rb), 512, q + 2);
        }
    }
    return 0;
}

// The metrics process: answers each connection on the listeners and closes
// it; exits when the pipe ends. Never returns.
@nondeterministic("the forked metrics process's loop: polls the listeners and the counters pipe, accepts and answers Prometheus scrapes; answers depend on clients, never on block results") fn vh_serve() -> u64 {
    syscall6(3, wsub(vh_wfd, 1), 0, 0, 0, 0, 0);
    while 1 == 1 fuel 18446744073709551615 {
        let np = 0;
        let k = 0;
        while k < 2 fuel 2 {
            if vh_mfd[k] != 0 && np < 2 {
                span_st64(bufaddr(vh_pf), 3, np, (wsub(vh_mfd[k], 1)) | (1 << 32));
                np = np + 1;
            }
            k = k + 1;
        }
        if np < 3 {
            span_st64(bufaddr(vh_pf), 3, np, (wsub(vh_rfd, 1)) | (1 << 32));
            np = np + 1;
        }
        syscall6(7, bufaddr(vh_pf), np, 1000, 0, 0, 0);
        let i = 0;
        while i < np && i < 3 fuel 3 {
            let e = span_ld64(bufaddr(vh_pf), 3, i);
            if ((e >> 48) & 65535) != 0 {
                if (e & 4294967295) == wsub(vh_rfd, 1) {
                    if vh_drain() == 1 {
                        exit(0);
                    }
                } else {
                    let c = syscall6(43, e & 4294967295, 0, 0, 0, 0, 0);
                    if c <= 4294967295 {
                        // SO_RCVTIMEO 1 s: a client that sends nothing
                        span_st64(bufaddr(vh_tv), 2, 0, 1);
                        span_st64(bufaddr(vh_tv), 2, 1, 0);
                        syscall6(54, c, 1, 20, bufaddr(vh_tv), 16, 0);
                        syscall6(0, c, bufaddr(vh_rq), 4096, 0, 0, 0);
                        let n = vh_resp();
                        if n > VH_RS {
                            n = VH_RS;
                        }
                        // send(MSG_NOSIGNAL): a scraper gone before
                        // its answer must not SIGPIPE this process
                        syscall6(44, c, bufaddr(vh_rs), n, 16384, 0, 0);
                        syscall6(3, c, 0, 0, 0, 0, 0);
                    }
                }
            }
            i = i + 1;
        }
    }
    return 0;
}

// Around the forks of processes that read no state at all (the sender
// recovery workers, the RPC's front workers, this file's metrics
// process): on 1 leaves store/state.tl's fixed range (st_init's pool, tables
// and slabs, from ST_FIX up to st_fixp; the pool alone when it is not at
// ST_FIX) out of the next forks (store/mpt_mem.tl mm_fork_idle), on 0
// gives it back. Forked over a loaded state-bloat dump, such children held
// the state's pages as they were at the fork, so every page the validator
// and its mempool process (node/spv.tl, replaying the same writes) then
// wrote was copied while the seven idle children kept the originals: on
// bloat1gf (22.8M slots, ~13 GB of state) the process tree passed
// MEM_CAP=24G within 90 s of txgen's load (docs/REAL_STATE.md, "Build
// path").
fn vh_fork_idle(on: u64) -> u64 {
    if mm_pool != ST_FIX || st_fixp <= ST_FIX {
        return mm_fork_idle(on, 0, 0);
    }
    return mm_fork_idle(on, ST_FIX, st_fixp - ST_FIX);
}

// Before the mempool process forks (node/val_glue.tl, before spv_start,
// after the RPC's front workers): the metrics process when X or Y listens.
@nondeterministic("creates the counters pipe (pipe2) and forks the metrics process: process setup outside block results") fn vh_go() -> u64 {
    if vh_mfd[0] == 0 && vh_mfd[1] == 0 {
        return 0;
    }
    // pipe2, O_NONBLOCK | O_CLOEXEC
    if syscall6(293, bufaddr(vh_pp), 526336, 0, 0, 0, 0) != 0 {
        return 1;
    }
    vh_rfd = (vh_pp[0] | (vh_pp[1] << 8) | (vh_pp[2] << 16)) + 1;
    vh_wfd = (vh_pp[4] | (vh_pp[5] << 8) | (vh_pp[6] << 16)) + 1;
    // it reads no state: it forks without it (vh_fork_idle)
    vh_fork_idle(1);
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        ly_child();
        vh_serve();
    }
    vh_fork_idle(0);
    // the validator keeps no copy of the listeners or the read end
    syscall6(3, wsub(vh_rfd, 1), 0, 0, 0, 0, 0);
    let k = 0;
    while k < 2 fuel 2 {
        if vh_mfd[k] != 0 {
            syscall6(3, wsub(vh_mfd[k], 1), 0, 0, 0, 0, 0);
        }
        k = k + 1;
    }
    return 0;
}

// ---- JSON-RPC methods -----------------------------------------------------

enum VhMethod {
    None,
    Fund,
    Dclr,
    Aclr,
    Cver,
}

// Which of the methods m is (VhMethod.None: none of them).
@span(m, mn) fn vh_method(m: u64, mn: u64) -> VhMethod {
    if mn > 65536 {
        return VhMethod.None;
    }
    if vh_fon == 1 && rq_eq(m, mn, bufaddr(vh_k_fund)) == 1 {
        return VhMethod.Fund;
    }
    if rq_eq(m, mn, bufaddr(vh_k_dclr)) == 1 {
        return VhMethod.Dclr;
    }
    if rq_eq(m, mn, bufaddr(vh_k_aclr)) == 1 {
        return VhMethod.Aclr;
    }
    if rq_eq(m, mn, bufaddr(vh_k_cver)) == 1 {
        return VhMethod.Cver;
    }
    return VhMethod.None;
}

const VH_CAP = 16384;
var vh_e: [u8; VH_CAP];    // the transaction being encoded
var vh_ep: u64;

fn vh_e8(b: u64) -> u64 {
    let p = vh_ep;
    if p < VH_CAP {
        vh_e[p] = b & 255;
        vh_ep = p + 1;
    }
    return 0;
}

fn vh_blen(v: u64) -> u64 {
    let x = v;
    let n = 0;
    while x > 0 && n < 8 fuel 8 {
        n = n + 1;
        x = x >> 8;
    }
    return n;
}

fn vh_ehdr(base: u64, l: u64) -> u64 {
    if l <= 55 {
        return vh_e8(base + l);
    }
    let n = vh_blen(l);
    vh_e8(base + 55 + n);
    while n > 0 fuel 8 {
        n = n - 1;
        vh_e8((l >> (n * 8)) & 255);
    }
    return 0;
}

fn vh_eu64(v: u64) -> u64 {
    if v < 0x80 && v != 0 {
        return vh_e8(v);
    }
    let n = vh_blen(v);
    vh_e8(0x80 + n);
    while n > 0 fuel 8 {
        n = n - 1;
        vh_e8((v >> (n * 8)) & 255);
    }
    return 0;
}

@span(a, n) fn vh_estr(a: u64, n: u64) -> u64 {
    if n == 1 {
        if load8(a) < 0x80 {
            return vh_e8(load8(a));
        }
    }
    vh_ehdr(0x80, n);
    let i = 0;
    while i < n fuel VH_CAP {
        vh_e8(load8(a + i));
        i = i + 1;
    }
    return 0;
}

// Moves n bytes of vh_e from s to d (they may overlap).
fn vh_mv(d: u64, s: u64, n: u64) -> u64 {
    if d > VH_CAP || s > VH_CAP || n > VH_CAP {
        exit(5);
    }
    if d <= s {
        let i = 0;
        while i < n fuel VH_CAP {
            let a = d + i;
            let b = s + i;
            if a < VH_CAP && b < VH_CAP {
                vh_e[a] = vh_e[b];
            }
            i = i + 1;
        }
    } else {
        let i = n;
        while i > 0 fuel VH_CAP {
            i = i - 1;
            let a = d + i;
            let b = s + i;
            if a < VH_CAP && b < VH_CAP {
                vh_e[a] = vh_e[b];
            }
        }
    }
    return 0;
}

// A list's start: three bytes kept for its header (vh_eend).
fn vh_ebegin() -> u64 {
    let s = vh_ep;
    vh_e8(0);
    vh_e8(0);
    vh_e8(0);
    return s;
}

fn vh_eend(s: u64) -> u64 {
    let e = vh_ep;
    if e > VH_CAP || s > e {
        exit(5);
    }
    let len = e - s;
    if len < 3 {
        exit(5);
    }
    let pay = len - 3;
    vh_ep = s;
    vh_ehdr(0xc0, pay);
    let d = vh_ep;
    if d > s + 3 {
        exit(5);
    }
    vh_mv(d, s + 3, pay);
    vh_ep = d + pay;
    return 0;
}

// The list ended at s open again (its payload after three bytes).
fn vh_ereopen(s: u64) -> u64 {
    let e = vh_ep;
    if e > VH_CAP || s >= e {
        exit(5);
    }
    let b = vh_e[s];
    let h = 1;
    if b > 0xf7 {
        h = 1 + b - 0xf7;
    }
    let len = e - s;
    if len < h {
        exit(5);
    }
    let pay = len - h;
    vh_mv(s + 3, s + h, pay);
    vh_ep = s + 3 + pay;
    return 0;
}

var vh_to: [u8; 20];
var vh_cd: [u8; 68];
var vh_sh: [u8; 32];
var vh_sig: [u8; 72];
var vh_ft: [u8; 20];
var vh_t20: [u8; 20];
var vh_ts: [u8; 16];
var vh_hs: [u8; 32];       // the transaction's hash (node/val_rpc.tl)
var vh_ret: u64;           // vh_fund's answer when it made one

// The signed mint transaction for vh_to in vh_e: its length, 0 when
// signing failed.
@nondeterministic("reads the wall clock for the faucet transaction's valid-before time (now + 25 s): a transaction this node submits to its pool, not a block result") fn vh_mint_tx(base_fee: u64) -> u64 {
    // mint(address,uint256)
    vh_cd[0] = 0x40;
    vh_cd[1] = 0xc1;
    vh_cd[2] = 0x0f;
    vh_cd[3] = 0x19;
    let i = 0;
    while i < 32 fuel 32 {
        vh_cd[4 + i] = 0;
        vh_cd[36 + i] = vh_amt[i];
        i = i + 1;
    }
    i = 0;
    while i < 20 fuel 20 {
        vh_cd[16 + i] = vh_to[i];
        vh_ft[i] = 0;             // pathUSD, 0x20c0 then zeros
        i = i + 1;
    }
    vh_ft[0] = 0x20;
    vh_ft[1] = 0xc0;
    syscall6(228, 0, bufaddr(vh_ts), 0, 0, 0, 0);
    let nt = vh_ntok;
    if nt > VH_TOK || base_fee > 1 << 62 {
        return 0;
    }
    vh_ep = 0;
    vh_e8(0x76);
    let s = vh_ebegin();
    vh_eu64(imp_chain);
    vh_eu64(1);
    vh_eu64(2 * base_fee + 1);
    vh_eu64(313256 * nt);
    let c = vh_ebegin();
    let t = 0;
    while t < nt fuel VH_TOK {
        let ci = vh_ebegin();
        i = 0;
        while i < 20 fuel 20 {
            vh_t20[i] = vh_tok[20 * t + i];
            i = i + 1;
        }
        vh_estr(bufaddr(vh_t20), 20);
        vh_e8(0x80);
        vh_estr(bufaddr(vh_cd), 68);
        vh_eend(ci);
        t = t + 1;
    }
    vh_eend(c);
    vh_e8(0xc0);          // no access list
    vh_e8(0xa0);          // nonce key 2^256-1: the expiring nonce
    i = 0;
    while i < 32 fuel 32 {
        vh_e8(0xff);
        i = i + 1;
    }
    vh_e8(0x80);          // nonce 0
    vh_eu64(wadd(span_ld64(bufaddr(vh_ts), 2, 0), 25));
    vh_e8(0x80);          // valid after: none
    vh_estr(bufaddr(vh_ft), 20);
    vh_e8(0x80);          // no fee payer signature
    vh_e8(0xc0);          // no authorizations
    vh_eend(s);
    let n = vh_ep;
    if n >= VH_CAP {
        return 0;
    }
    keccak256(bufaddr(vh_e), n, bufaddr(vh_sh));
    if sign_hash(bufaddr(vh_sh), bufaddr(vh_key), bufaddr(vh_sig)) != 0 {
        return 0;
    }
    vh_sig[64] = 27 + (vh_sig[64] & 1);
    vh_ereopen(s);
    vh_estr(bufaddr(vh_sig), 65);
    vh_eend(s);
    if vh_ep >= VH_CAP {
        return 0;
    }
    return vh_ep;
}

// tempo_fundAddress (rpc_np >= 1; base_fee the head's): its transaction in
// vh_e, its length; 0 when its answer is made instead (vh_ret: a bad
// address, no tokens, a failed signature).
fn vh_fund(base_fee: u64) -> u64 {
    let pn = rpc_pl[0];
    if pn > RQ_CAP {
        vh_ret = rpc_fail(1, 32602, bufaddr(vh_e_addr), 24);
        return 0;
    }
    let n = rq_hex(rq_param(0, pn), pn, bufaddr(vh_tmp), 64);
    if n != 20 {
        vh_ret = rpc_fail(1, 32602, bufaddr(vh_e_addr), 24);
        return 0;
    }
    let i = 0;
    while i < 20 fuel 20 {
        vh_to[i] = vh_tmp[i];
        i = i + 1;
    }
    if vh_ntok == 0 {
        vh_ret = vh_answer(VhMethod.Fund, 0);
        return 0;
    }
    let tn = vh_mint_tx(base_fee);
    if tn == 0 {
        vh_ret = rpc_fail(1, 32000, bufaddr(vh_e_sign), 24);
    }
    return tn;
}

// Method k's answer once its pool part is done (node/val_rpc.tl): for the
// faucet the array of vh_hs (n != 0) or none, for admin_clearTxpool n.
fn vh_answer(k: VhMethod, n: u64) -> u64 {
    if k == VhMethod.Fund {
        rj_arr();
        if n != 0 {
            rj_hex(bufaddr(vh_hs), 32);
        }
        rj_end_arr();
        return 0;
    }
    if k == VhMethod.Dclr {
        return rj_null();
    }
    if k == VhMethod.Aclr {
        return rj_num(n);
    }
    return rj_str(bufaddr(vh_cver), 16);
}
