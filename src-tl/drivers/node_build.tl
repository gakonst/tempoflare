// Offline block builder bench (scripts/node-build/bench.sh): the full-state
// validator's mempool, selection, execution, roots and seal (node/mempool.tl,
// node/propose.tl over node/voter.tl and node/import.tl) with no consensus
// and no network. stdin:
//   C, V, A and S lines and the E line of src-tl/node/genesis.sh <genesis> -
//     (block 0 is built from the alloc's state root, as val_glue does)
//   F <address, 40 hex>        an alloc account at nonce 1 holding 2^100
//                              units of pathUSD (0x20c0..00) and of
//                              AlphaUSD (0x20c0..01)
//   I <address, 40 hex>        ISSUER_ROLE on pathUSD for the address, an
//                              alloc slot (drivers/node_load.tl's mint and
//                              burn calls; scripts/node-replay/synth.sh)
//   X <sender> <kind> 0x<signed EIP-2718 bytes>   drivers/node_load.tl's
//                              lines (H lines are skipped), after every
//                              other line
// The X lines are read as the feed needs them, a window of NB_TXN
// transactions (hold, or NB_TXB bytes) at a time, so the input may be larger
// than the input buffer (synth.sh's chains); the first window is read
// before the clock starts, which for an input of at most NB_TXN
// transactions is all of it.
// usage: node_build <block ms> <feed> <recovery workers> <max blocks> [chain] [pipe] [hold] [seal] [unused] [ins]
//   ins: 1 counts the execution's instructions (instructions:u of this
//     thread by perf_event_open(2); node/import.tl imp_ins_now), without
//     the roots: each nb line's exec_ins= and the RESULT line's exec_ins=
//     and exec_ins_tx= (over every block; tests/node/ft_budget); with no
//     counter (perf_event_paranoid, a container) they read ins=none
//   block ms: each block's timestamp step (default 500)
//   feed: transactions added to the mempool before each block (0: as many
//     as the mempool holds before the first, the rest as room frees)
//   recovery workers: propose.tl rcw_start (0: senders recovered in the
//     selection's classification)
//   max blocks: stop after this many (0: when the mempool is empty)
//   chain: 1 prints the chain for a check by another node: the funding as
//     S lines, then "B <n> <hash> 0" and "R <block hex>" per block from 0
//     (0: "H <n> <hash>" per block built instead, nb_hline); 2 (keep)
//     is the timed run of 0 that also keeps the chain it measured: the
//     funding as A and S lines before the clock, each block's hash and
//     bytes written raw to fd 3 (nb_keep: a write(2) a block, outside the
//     stage timers), and after the RESULT line those blocks as the B and R
//     lines of chain 1 (nb_keep_dump: fd 3 must be a regular file open for
//     reading and writing, empty at the start)
//   hold: the transactions a window of X lines holds (default and at most
//     NB_TXN; tests/node/synth reads its input in small ones)
//   seal: 1 with pipe, deferred sealing (the sealer process below)
// The first block's feed is added and its senders recovered before the
// clock starts. Then each block: the next block's feed through mp_add
// (admit) and posted to the recovery workers (post), which recover those
// senders while this block is built, as a validator's workers do while it
// builds or votes; vt_node_propose on the tip (prop: the selection's
// classification, which takes the workers' senders or recovers the rest
// itself, lane nonce reads and merge, the execution, its state root, the
// seal, from propose.tl's per-stage timers) and vt_node_finalized (fin:
// commit, the mempool drops what the block included). Prints one
//   nb blk=<n> txs= gas= admit_us= post_us= prop_us= cls_us= lres_us=
//      merge_us= exec_us= root_us= seal_us= fin_us= live= pflt= fflt= cap=
//   (live: the mempool's entries after the block; pflt, fflt: this
//   process's minor faults in the proposal and in finalization; cap: the
//   selection's cap it was built with, propose.tl pr_selcap)
// line per block and a summary
//   RESULT blocks= txs= gas= built= all_built= total_us= tx_per_s=
//      mgas_per_s= admit_tx_s= select_tx_s= exec_tx_s= root_tx_s=
//      seal_tx_s= fin_tx_s= p50_txs= max_txs= lwalk= ...
// (a stage's tx_s: the transactions over that stage's time alone; tx_per_s
// over all of them; all_built: 1 when every block was built and became the
// tip; lwalk: the entries propose.tl's pr_link_to met placing arrivals on
// their nonce lanes, about one an arrival when they come in order), with
// TL_PAR set followed by node/import.tl's par_* fields.

// the proposed block's bytes when the proposal hook keeps them elsewhere
// (drivers/node_build_xe.tl: xe's block buffer), else pr_buf: main sets it
// to pr_buf, so it is a span global of PR_CAP bytes (xe's XPP_CAP)
var nb_blk: u64;
var nb_blk_n: u64;
const NB_WN = 640;
var nb_w: [u8; NB_WN] = "admit_us post_us prop_us cls_us lres_us merge_us exec_us root_us seal_us fin_us live blocks txs gas built all_built total_us tx_per_s mgas_per_s admit_tx_s select_tx_s exec_tx_s root_tx_s seal_tx_s fin_tx_s prop_other_us p50_txs max_txs rcw_hit skip cut left wait_us fill_us dump_us e_wait_us s_wait_us apply_tx_s fill_tx_s dump_tx_s pipe s_busy_us sealer k_apply_tx_s k_root_tx_s k_rroot_tx_s k_txr_tx_s k_seal_tx_s k_fin_tx_s k_wait_us k_busy_us e_kwait_us k_slow k_retry k_bad k_reorg k_dead lwalk pflt fflt ";
var nb_clk: [u8; 16];       // clock_gettime's timespec
var nb_e_nonce: [u8; 64];   // 8
var nb_e_ts: u64;
var nb_e_gl: u64;
var nb_e_bf: u64;
var nb_e_fl: u64;
var nb_e_bu: u64;
var nb_e_xb: u64;
var nb_e_diff: [u8; 64];    // 32
var nb_e_mix: [u8; 64];     // 32
var nb_e_cb: [u8; 64];      // 32 (20 used)
const NB_EXN = 65536;
var nb_e_extra: [u8; NB_EXN];
var nb_e_xn: u64;
var nb_e_zero: [u8; 256];   // 256 zero bytes
var nb_e_root: [u8; 64];    // 32
var nb_e_req: [u8; 64] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
var nb_e_rq: [u8; 32];      // nb_e_req's bytes
const NB_G0 = 131072;       // block 0's bytes: a header with at most NB_EXN bytes of extra data
var nb_g0: [u8; NB_G0];
const NB_TXN = 4194304;     // transactions held
const NB_TXB = 1073741824;  // their bytes
var nb_txb: u64;            // NB_TXB bytes (nd_alloc)
var nb_off: [u64; NB_TXN];  // each held transaction's offset in nb_txb
var nb_len: [u64; NB_TXN];  // and its length
var nb_n: u64;              // X lines read
var nb_used: u64;           // of them fed to the mempool
var nb_w0: u64;             // the held window's first (nb_off and nb_len index from it)
var nb_eof: u64;            // stdin ended
var nb_hold: u64;           // transactions a window holds (hold)
const NB_LOW = 4194304;     // nb_fill reads more below this many unread bytes (a line is shorter)
var nb_rk: [u8; 64];        // a role slot's key
var nb_one: [u8; 32];       // the word 1
var nb_chain: u64;
var nb_gas: Gas;
var nb_tok0: [u8; 32];      // pathUSD (20 bytes)
var nb_tok1: [u8; 32];      // AlphaUSD (20 bytes)
var nb_big: [u8; 32];       // 2^100
var nb_zero: [u8; 64];      // 64 zero bytes
var nb_k: [u8; 64];
const NB_BN = 65536;
var nb_bt: [u64; NB_BN];    // per block: transactions

// The buffers nd_alloc'd at start (span globals), each halting on 0.
@span(return, NB_TXB) fn nb_txbm() -> u64 { if nb_txb == 0 { exit(95); } return nb_txb; }
@span(return, PR_CAP) fn nb_blkm() -> u64 { if nb_blk == 0 { exit(95); } return nb_blk; }

// The word at off in the n bytes at b; halts past them.
@span(b, n) fn nb_ld(b: u64, n: u64, off: u64) -> u64 {
    if off > n || n - off < 8 {
        rt_fatal(70);
        return 0;
    }
    return load64(b + off);
}

// The word v at off in the n bytes at b; halts past them.
@span(b, n) fn nb_st(b: u64, n: u64, off: u64, v: u64) -> u64 {
    if off > n || n - off < 8 {
        rt_fatal(70);
        return 0;
    }
    store64(b + off, v);
    return 0;
}

// The byte at off in the n bytes at b; halts past them.
@span(b, n) fn nb_ld8(b: u64, n: u64, off: u64) -> u64 {
    if off >= n {
        rt_fatal(70);
        return 0;
    }
    return load8(b + off);
}

// The byte v at off in the n bytes at b; halts past them.
@span(b, n) fn nb_st8(b: u64, n: u64, off: u64, v: u64) -> u64 {
    if off >= n {
        rt_fatal(70);
        return 0;
    }
    store8(b + off, v & 255);
    return 0;
}

// a / b, 0 when b is 0 (the summary's rates divide by a time and a count
// of at least 1).
fn nb_div(a: u64, b: u64) -> u64 {
    if b == 0 {
        return 0;
    }
    return a / b;
}

// n a second over us microseconds, as the summary prints its rates:
// n * 10^6 / (us + 1).
fn nb_rate(n: u64, us: u64) -> u64 {
    return nb_div(wmul(n, 1000000), wadd(us, 1));
}

fn nb_us() -> u64 {
    syscall6(228, 1, bufaddr(nb_clk), 0, 0, 0, 0);
    let c = bufaddr(nb_clk);
    return wadd(wmul(mem_ld64(c, 2, 0), 1000000), mem_ld64(c, 2, 1) / 1000);
}

// perf_event_attr (128 bytes): PERF_TYPE_HARDWARE, size 128,
// PERF_COUNT_HW_INSTRUCTIONS, exclude_kernel and exclude_hv; for this
// thread on any CPU, close-on-exec. 1 when it is open.
var nb_pa: [u8; 128];
var nb_ins_tot: u64;

@trusted("perf_event_open(2) of the attr nb_pa, 128 bytes whose size field (128) is all the kernel reads; no other memory argument") fn nb_perf_open() -> u64 {
    return syscall6(298, bufaddr(nb_pa), 0, 18446744073709551615, 18446744073709551615, 8, 0);
}

fn nb_ins_open() -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        nb_pa[i] = 0;
        i = i + 1;
    }
    nb_pa[4] = 128;      // size
    nb_pa[8] = 1;        // config
    nb_pa[40] = 96;      // flags
    let fd = nb_perf_open();
    if fd >= 65536 {
        return 0;
    }
    imp_ins_fd = fd + 1;
    return 1;
}

// " exec_ins=v", or " ins=none" without the counter.
fn nb_ins_kv(v: u64) -> u64 {
    put(' ');
    if imp_ins_fd == 0 {
        put('i'); put('n'); put('s'); put('='); put('n'); put('o'); put('n'); put('e');
        return 0;
    }
    put('e'); put('x'); put('e'); put('c'); put('_'); put('i'); put('n'); put('s'); put('=');
    put_num(v);
    return 0;
}

fn nb_arg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = sys_argv_raw(i);     // into sys.tl's sys_arg
    if n > 31 {
        n = 31;
    }
    let v = 0;
    let k = 0;
    while k < n fuel 32 {
        v = wsub(wadd(wmul(v, 10), sys_arg[k]), '0');
        k = k + 1;
    }
    return v;
}

// The microsecond exec figures: " exec_us_f=v" on an nb line (w 0), or
// " exec_tx_s_f=v" in RESULT (w 1).
fn nb_usf(w: u64, v: u64) -> u64 {
    put(' '); put('e'); put('x'); put('e'); put('c'); put('_');
    if w == 0 {
        put('u'); put('s');
    } else {
        put('t'); put('x'); put('_'); put('s');
    }
    put('_'); put('f'); put('=');
    put_num(v);
    return 0;
}

fn nb_kv(c0: u64, c1: u64, c2: u64, v: u64) -> u64 {
    put(' ');
    put(c0);
    if c1 != 0 {
        put(c1);
    }
    if c2 != 0 {
        put(c2);
    }
    put('=');
    put_num(v);
    return 0;
}

// a - b, or 0 when b is larger: the stage times are rounded to the
// millisecond (pr_ms_exec), so on blocks of a millisecond or less their sum
// can pass the whole proposal's.
fn nb_sat(a: u64, b: u64) -> u64 {
    if a > b {
        return a - b;
    }
    return 0;
}

// " <word k of nb_w>=<v>".
// This process's minor faults so far: field 10 (minflt) of /proc/self/stat
// (sys.tl sys_read_file), for the nb line's pflt= and fflt= (the faults
// in the proposal and in finalization).
var nb_statp: [u8; 16] = "/proc/self/stat";
var nb_statb: [u8; 1024];
fn nb_minflt() -> u64 {
    let n = sys_read_file(bufaddr(nb_statp), bufaddr(nb_statb), 1024);
    if n > 1024 {
        return 0;
    }
    let i = 0;
    let at = 0;
    while i < n fuel 1024 {
        if nb_statb[i] == ')' {
            at = i + 1;
        }
        i = i + 1;
    }
    let f = 0;
    while at < n && f < 8 fuel 1024 {
        if nb_statb[at] == ' ' {
            f = f + 1;
        }
        at = at + 1;
    }
    let v = 0;
    while at < n fuel 1024 {
        let c = nb_statb[at];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        at = at + 1;
    }
    return v;
}

fn nb_kw(k: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    let n = 0;
    while i < NB_WN && n < k fuel NB_WN {
        if nb_w[i] == ' ' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < NB_WN && nb_w[i] != ' ' fuel NB_WN {
        put(nb_w[i]);
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

@span(a, n) fn nb_hex(a: u64, n: u64) -> u64 {
    if n > 268435456 {
        rt_fatal(70);
        return 0;
    }
    put('0');
    put('x');
    put_hex(a, n);
    return 0;
}

// "H <n> 0x<hash>": block n's hash, printed for every block built when the
// chain is not printed inline (chain 0 and 2), outside the stage timers (a
// 32-byte hex a block): scripts/node-build/bench.sh CHECK imports chain 2's
// kept blocks only when their hashes are these, block for block.
@span(h, 32) fn nb_hline(num: u64, h: u64) -> u64 {
    put('H'); put(' '); put_num(num); put(' '); nb_hex(h, 32); put('\n');
    return 0;
}

// Chain 2 (keep): block num, its hash h and its n bytes at a as one raw
// record on fd 3 (num, n, the hash: 48 bytes, then the bytes), a write(2)
// each with no encoding, so the timed run keeps the chain it measured at
// the cost of a copy into the file's pages. One process writes the blocks
// at a time (the executor, or the sealer when there is one) and a forked
// one shares fd 3's offset, so the records follow block order. Exits 73
// when fd 3 takes no write (not open: bench.sh CHECK opens it).
const NB_KFD = 3;
var nb_kh: [u8; 48];
@span(h, 32, a, n) fn nb_keep(num: u64, h: u64, a: u64, n: u64) -> u64 {
    let r = bufaddr(nb_kh);
    store64(r, num);
    store64(r + 8, n);
    hd_copy(mem_sl(r, 48, 16, 32), h, 32);
    if sys_write_all(NB_KFD, r, 48) != 0 || sys_write_all(NB_KFD, a, n) != 0 {
        px_exit(73);
    }
    return 0;
}

// pread(2) n bytes of fd 3 at off into a; 0 when all were read.
@span(a, n) fn nb_kread(a: u64, n: u64, off: u64) -> u64 {
    let k = 0;
    let it = 0;
    while k < n && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let r = syscall6(17, NB_KFD, a + k, n - k, wadd(off, k), 0, 0);
        if slt(r, 0) == 1 || r == 0 || r > n - k {
            return 1;
        }
        k = k + r;
    }
    return 0;
}

// After the RESULT line, outside the timed window: the records nb_keep
// wrote, from the start of fd 3, as chain 1's "B <n> <hash> 0" and "R
// <block hex>" lines. Exits 73 on a record cut short or larger than a
// block.
fn nb_keep_dump() -> u64 {
    if nb_chain != 2 {
        return 0;
    }
    let b = nd_mmap(PR_CAP);
    let r = bufaddr(nb_kh);
    let off = 0;
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let g = syscall6(17, NB_KFD, r, 48, off, 0, 0);
        if g == 0 {
            break;
        }
        if g != 48 {
            px_exit(73);
            return 0;
        }
        let num = load64(r);
        let n = load64(r + 8);
        if n > PR_CAP {
            px_exit(73);
            return 0;
        }
        let bs = mem_sl(b, PR_CAP, 0, n);
        if nb_kread(bs, n, wadd(off, 48)) != 0 {
            px_exit(73);
            return 0;
        }
        put('B'); put(' '); put_num(num); put(' '); nb_hex(mem_sl(r, 48, 16, 32), 32); put(' '); put('0'); put('\n');
        put('R'); put(' '); nb_hex(bs, n); put('\n');
        off = wadd(off, wadd(48, n));
    }
    flush();
    return 0;
}

// The E line (genesis.sh with no RPC): block 0's header fields.
fn nb_gen_line() -> u64 {
    if get_hex(bufaddr(nb_e_nonce), 64) != 8 {
        exit(61);
    }
    nb_e_ts = get_dec();
    nb_e_gl = get_dec();
    nb_e_bf = get_dec();
    nb_e_fl = get_dec();
    nb_e_bu = get_dec();
    nb_e_xb = get_dec();
    if get_hex(bufaddr(nb_e_diff), 64) != 32 || get_hex(bufaddr(nb_e_mix), 64) != 32 || get_hex(bufaddr(nb_e_cb), 64) != 20 {
        exit(61);
    }
    nb_e_xn = get_hex(bufaddr(nb_e_extra), NB_EXN);
    return 0;
}

// Block 0 from the E line over the loaded alloc, into nb_g0; its length
// (node/val_glue.tl vg_gen_synth).
fn nb_gen_synth() -> u64 {
    if state_root(bufaddr(nb_e_root)) != IfRes.Ok {
        exit(62);
    }
    let i = 0;
    while i < 32 fuel 32 {
        nb_e_rq[i] = (hex_val(nb_e_req[2 * i]) * 16 + hex_val(nb_e_req[2 * i + 1])) & 255;
        i = i + 1;
    }
    let z = imp_trim32(bufaddr(nb_e_diff));
    let xn = nb_e_xn;
    if z > 32 || xn > NB_EXN {
        exit(62);
    }
    enc_init();
    let b = enc_list_begin();
    let h = enc_list_begin();
    enc_u64(0);
    enc_u64(0);
    enc_u64(nb_e_ts % 1000);
    let e = enc_list_begin();
    enc_str(bufaddr(nb_e_zero), 32);
    enc_str(imp_eo_m(), 32);
    enc_str(bufaddr(nb_e_cb), 20);
    enc_str(bufaddr(nb_e_root), 32);
    enc_str(imp_er_m(), 32);
    enc_str(imp_er_m(), 32);
    enc_str(bufaddr(nb_e_zero), 256);
    let zl = 32 - z;
    enc_str(mem_sl(bufaddr(nb_e_diff), 64, z, zl), zl);
    enc_u64(0);
    enc_u64(nb_e_gl);
    enc_u64(0);
    enc_u64(nb_e_ts);
    enc_str(bufaddr(nb_e_extra), xn);
    enc_str(bufaddr(nb_e_mix), 32);
    enc_str(bufaddr(nb_e_nonce), 8);
    if (nb_e_fl & 1) != 0 {
        enc_u64(nb_e_bf);
    }
    if (nb_e_fl & 2) != 0 {
        enc_str(imp_er_m(), 32);
    }
    if (nb_e_fl & 4) != 0 {
        enc_u64(nb_e_bu);
        enc_u64(nb_e_xb);
        enc_str(bufaddr(nb_e_zero), 32);
    }
    if (nb_e_fl & 8) != 0 {
        enc_str(bufaddr(nb_e_rq), 32);
    }
    enc_list_end(e);
    enc_list_end(h);
    let t = enc_list_begin();
    enc_list_end(t);
    let o = enc_list_begin();
    enc_list_end(o);
    if (nb_e_fl & 2) != 0 {
        let w = enc_list_begin();
        enc_list_end(w);
    }
    enc_list_end(b);
    let n = wp;
    if cap_full != 0 || n > NB_G0 {
        exit(62);
    }
    mem_copy(bufaddr(nb_g0), wb, n);
    return n;
}

var nb_ek13: [u8; 16] = "TL_NB_NOACCT=";
var nb_noacct: u64;          // TL_NB_NOACCT
var nb_noacct_rd: u64;       // 1 once read

// F: balances[addr] of both tokens as alloc slots (printed as S lines for
// the chain's check).
@span(a20, 20) fn nb_fund(a20: u64) -> u64 {
    // nonce 1: an account that sent before (a first transaction pays for
    // the new account, 250k gas, which a devnet's warm senders do not).
    // TL_NB_NOACCT=1 (a test knob, tests/node/xe_m1): no account record at
    // all, only the balance slots, as the bloat dump's holders txgen draws
    // its senders and recipients from
    if nb_noacct_rd == 0 {
        nb_noacct = imp_env(bufaddr(nb_ek13), 13, 0);
        nb_noacct_rd = 1;
    }
    let z = bufaddr(nb_zero);
    let k = bufaddr(nb_k);
    let t0 = bufaddr(nb_tok0);
    let t1 = bufaddr(nb_tok1);
    let big = bufaddr(nb_big);
    if nb_noacct != 1 {
        prestate_account(a20, z, 1, z, 0);
    }
    xe_seed(a20);                // src-tl/xe: the account indexed before the clock
    if nb_chain != 0 && nb_noacct != 1 {
        put('A'); put(' '); nb_hex(a20, 20); put(' '); nb_hex(z, 32); put(' '); put('1'); put(' '); put('0'); put('x'); put('\n');
    }
    np_bal_slot(k, a20);
    prestate_slot(t0, k, big);
    prestate_slot(t1, k, big);
    if nb_chain != 0 {
        put('S'); put(' '); nb_hex(t0, 20); put(' '); nb_hex(k, 32); put(' '); nb_hex(big, 32); put('\n');
        put('S'); put(' '); nb_hex(t1, 20); put(' '); nb_hex(k, 32); put(' '); nb_hex(big, 32); put('\n');
    }
    return 0;
}

// I: roles[addr][ISSUER_ROLE] of pathUSD = 1 as an alloc slot (printed as
// an S line for the chain's check).
@span(a20, 20) fn nb_issuer(a20: u64) -> u64 {
    np_init();
    let rk = bufaddr(nb_rk);
    let sk = mem_sl(rk, 64, 32, 32);
    hd_map(rk, a20, 20, T20_ROLES);
    if np_r_issuer == 0 {
        exit(95);
    }
    hd_map2(sk, np_r_issuer, 32, rk);
    prestate_slot(bufaddr(nb_tok0), sk, bufaddr(nb_one));
    if nb_chain != 0 {
        put('S'); put(' '); nb_hex(bufaddr(nb_tok0), 20); put(' '); nb_hex(sk, 32); put(' '); nb_hex(bufaddr(nb_one), 32); put('\n');
    }
    return 0;
}

// TL_NB_RING=<n> (a test knob: tests/node/xe_m1): NonceManager's expiring
// nonce ring as a chain whose ring has come round, as alloc slots before
// the genesis anchor (so the generic path and xe both start from it, and
// printed as S lines in chain mode for the check's validator): the n slots
// from pointer NB_RN - n / 2 on (wrapping at NB_RN to 0) hold the hashes
// keccak256(u(j) . u(0x7865)) of offset j, each with seen[hash] = 1
// (expired from a block time of 1 s on); every seventh (j % 7 == 3) has no
// seen entry and every eleventh (j % 11 == 5) holds the previous slot's
// hash again (a hash in two slots). ring_ptr is the first of them.
// TL_NB_RING_LIVE=<j + 1> gives offset j's hash seen = TL_NB_RING_LEXP
// (default 4) instead: still live when the pointer reaches it early (the
// ring is full: the transaction is invalid until the block time passes it).
const NB_RN = 3000000;
var nb_ek10: [u8; 16] = "TL_NB_RING=";
var nb_ek11: [u8; 24] = "TL_NB_RING_LIVE=";
var nb_ek12: [u8; 24] = "TL_NB_RING_LEXP=";

// One NonceManager alloc slot (an S line in chain mode).
@span(a20, 20, k32, 32, v32, 32) fn nb_rslot(a20: u64, k32: u64, v32: u64) -> u64 {
    prestate_slot(a20, k32, v32);
    if nb_chain != 0 {
        put('S'); put(' '); nb_hex(a20, 20); put(' '); nb_hex(k32, 32); put(' '); nb_hex(v32, 32); put('\n');
    }
    return 0;
}

fn nb_ring_fill() -> u64 {
    let n = imp_env(bufaddr(nb_ek10), 11, 0);
    if n == 0 {
        return 0;
    }
    if n > NB_RN {
        n = NB_RN;
    }
    let live = imp_env(bufaddr(nb_ek11), 16, 0);
    let lexp = imp_env(bufaddr(nb_ek12), 16, 4);
    let b = nd_alloc(256);
    let na = mem_sl(b, 256, 0, 32);          // the NonceManager, 20 bytes
    let pre = mem_sl(b, 256, 32, 64);        // a mapping key's preimage
    let h = mem_sl(b, 256, 96, 32);          // the slot's hash
    let k = mem_sl(b, 256, 128, 32);         // a slot key
    let v = mem_sl(b, 256, 160, 32);         // a value
    hd_zero(b, 256);
    store8(na, 0x4e);
    store8(na + 1, 0x4f);
    store8(na + 2, 0x4e);
    store8(na + 3, 0x43);
    store8(na + 4, 0x45);
    let p0 = NB_RN - n / 2;
    let j = 0;
    while j < n fuel NB_RN {
        let p = p0 + j;
        if p >= NB_RN {
            p = p - NB_RN;
        }
        let dup = 0;
        if j % 11 == 5 {
            dup = 1;
        }
        if dup == 0 {
            hd_u64_32(pre, j);
            hd_u64_32(pre + 32, 0x7865);
            keccak256(pre, 64, h);
        }
        hd_u64_32(pre, p);
        hd_u64_32(pre + 32, HD_RING);
        keccak256(pre, 64, k);
        nb_rslot(na, k, h);
        if dup == 0 && j % 7 != 3 {
            hd_copy(pre, h, 32);
            hd_u64_32(pre + 32, HD_SEEN);
            keccak256(pre, 64, k);
            if live == j + 1 {
                hd_u64_32(v, lexp);
            } else {
                hd_u64_32(v, 1);
            }
            nb_rslot(na, k, v);
        }
        j = j + 1;
    }
    hd_u64_32(k, HD_RING_PTR);
    hd_u64_32(v, p0);
    nb_rslot(na, k, v);
    return 0;
}

// Keeps at least NB_LOW unread bytes in inb (fewer only at the end of
// stdin): the unread tail moves to the buffer's start and stdin fills the
// rest.
fn nb_fill() -> u64 {
    let len = in_len;
    let p = ip;
    if len > IN_CAP || p > len {
        rt_fatal(70);
        return 0;
    }
    if nb_eof == 1 || len - p >= NB_LOW {
        return 0;
    }
    let u = len - p;
    mem_copy(bufaddr(inb), mem_sl(bufaddr(inb), IN_CAP, p, u), u);
    in_len = u;
    ip = 0;
    let n = u;
    let it = 0;
    while it < IN_CAP && n < IN_CAP fuel IN_CAP {
        it = it + 1;
        let r = read(0, inb, n, IN_CAP - n);
        if r == 0 || r > IN_CAP {
            nb_eof = 1;
            break;
        }
        n = wadd(n, r);
        in_len = n;
    }
    return 0;
}

// Reads the next window of X lines into nb_txb from its start (every held
// transaction was fed: mp_add copies them); the number read.
fn nb_pull() -> u64 {
    let txb = nb_txbm();
    let hold = nb_hold;
    if hold > NB_TXN {
        hold = NB_TXN;
    }
    let txo = 0;
    let cnt = 0;
    nb_w0 = nb_n;
    let it = 0;
    while it < NB_TXN && cnt < hold && txo <= NB_TXB - MP_MAXTX fuel NB_TXN {
        it = it + 1;
        nb_fill();
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag != 'X' {
            skip_line();
            continue;
        }
        get_dec();
        get_dec();
        let n = get_hex(txb + txo, NB_TXB - txo);
        if n > NB_TXB - txo {
            rt_fatal(70);
            return 0;
        }
        nb_off[cnt] = txo;
        nb_len[cnt] = n;
        txo = txo + n;
        cnt = cnt + 1;
    }
    nb_n = wadd(nb_n, cnt);
    return cnt;
}

// 1 when transactions are left to feed (read or still in stdin).
fn nb_more() -> u64 {
    if nb_used < nb_n {
        return 1;
    }
    return nb_pull() > 0;
}

// Adds up to k transactions to the mempool, reading more X lines as the
// window runs out; the number added.
fn nb_feed(k: u64) -> u64 {
    let a = 0;
    while a < k && a < NB_TXN fuel NB_TXN {
        if mp_live >= MP_N - 1 || nb_more() == 0 {
            break;
        }
        let i = wsub(nb_used, nb_w0);
        if i >= NB_TXN {
            rt_fatal(70);
            return 0;
        }
        let n = nb_len[i];
        mp_add(mem_sl(nb_txbm(), NB_TXB, nb_off[i], n), n);
        nb_used = wadd(nb_used, 1);
        a = a + 1;
    }
    return a;
}

// ---- pipelined build (pipe 1) ----
// The selection runs in its own process (the selector, forked once after
// the input is read) while this one (the executor) builds: the selector
// owns the mempool, the recovery workers, the classification and the
// selection (propose.tl pr_pipe_select), the executor the state, the
// chain and the build (pr_pipe_build: execution, roots, seal, then
// vt_node_finalized). They share one mapping with two rings of NBP_D slots:
// the selector writes each selection (the transactions' bytes and senders)
// to a selection slot and runs at most NBP_AHEAD blocks ahead; the executor
// builds it, then writes to a result slot which transactions the block
// included and the block's write set (state_full.tl ovl_dump), which the
// selector applies to its own copy of the state (ovl_load, no roots:
// state_par_settle) before the lane nonces it reads next. So block n + 1
// is selected while block n executes. Header: 0 selections sent, 8 blocks
// built, 16 results applied, 24 the selector is done selecting, 32 the
// executor stopped, 40 the selector's figures are in, 48 the clock's start
// (the selector's first selection), then its figures from 64.
// Selection slot: 0 transactions, then from 64 per transaction 8 length,
// 24 sender (20), 8 its conflict group (nbp_gid), its bytes padded to 8. Result slot: 0 built (1), 8
// transactions selected, 16 write set length, then from 64 a byte per
// transaction (1 included, 2 cut, 0 struck), the write set at
// 64 + PR_MAXTX.
const NBP_D = 4;
const NBP_AHEAD = 2;
const NBP_SEL = 8388608;
const NBP_RES = 33554432;
const NBP_MAP = 167776256;      // 4096 + NBP_D * (NBP_SEL + NBP_RES)
const NBP_WS = 33521600;        // a result slot's write set: NBP_RES - 64 - PR_MAXTX
var nbp: u64;                   // NBP_MAP shared bytes (nd_mmap_shared)
var nbp_ppid: u64;              // the executor, the selector's parent
var nbp_grp: u64;               // 1: conflict groups for the executor's TL_PAR workers (pipe 2)
var nbp_ls: [u64; 131072];      // selector: each slot's mempool entries (NBP_D x PR_MAXTX)
var nbp_ts: [u8; 16];           // nanosleep's timespec

@span(return, NBP_MAP) fn nbp_m() -> u64 { if nbp == 0 { exit(95); } return nbp; }

@span(return, NBP_SEL) fn nbp_sel(k: u64) -> u64 {
    return mem_sl(nbp_m(), NBP_MAP, 4096 + (k % NBP_D) * NBP_SEL, NBP_SEL);
}

@span(return, NBP_RES) fn nbp_res(k: u64) -> u64 {
    return mem_sl(nbp_m(), NBP_MAP, 4096 + NBP_D * NBP_SEL + (k % NBP_D) * NBP_RES, NBP_RES);
}

fn nbp_nap(ns: u64) -> u64 {
    let t = bufaddr(nbp_ts);
    mem_st64(t, 2, 0, 0);
    mem_st64(t, 2, 1, ns);
    syscall6(35, bufaddr(nbp_ts), 0, 0, 0, 0, 0);
    return 0;
}

// Selector: result k (the block of selection k) applied: its entries out of
// flight (included ones dropped, struck ones struck, cut ones back), its
// write set on the state. Its strikes mirror the executor's pr_strike
// verdicts (a 0 flag is an entry pr_strike struck there), so it holds the
// grant (mempool.tl mp_strike is @effect(strike)).
@grant(strike) fn nbp_apply(k: u64) -> u64 {
    let res = nbp_res(k);
    let b = (k % NBP_D) * PR_MAXTX;
    let n = load64(res + 8);
    if n > PR_MAXTX {
        rt_fatal(99);
        return 0;
    }
    let i = 0;
    while i < n fuel PR_MAXTX {
        let s = nbp_ls[b + i];
        if s >= MP_N {
            rt_fatal(99);
            return 0;
        }
        pr_fly[s] = 0;
        let f = load8(res + 64 + i);
        if f == 1 {
            mp_drop(s);
        } else if f == 0 {
            mp_strike(s);
        }
        i = i + 1;
    }
    let wl = load64(res + 16);
    if wl > NBP_WS {
        exit(71);
    }
    if vtx_ovl_open(0) != IfRes.Ok || vpl_state_begin_block(wadd(k, 1), 0) != IfRes.Ok || ovl_load(mem_sl(res, NBP_RES, 64 + PR_MAXTX, wl), wl) != IfRes.Ok {
        exit(71);
    }
    state_par_settle();
    return 0;
}

// Selector: conflict groups of the selection. Each transaction's sender,
// and the recipient of a pathUSD-style transfer (a type-2 call of
// transfer(address,uint256): nbp_rcp), are nodes; a transaction joins its
// sender's and recipient's groups (union-find) unless the group would
// pass NBP_GCAP of the block, past which a recipient (a TIP-20 balance the
// workers already treat as a delta window, #383) stays apart. nbp_gid[i]:
// the index of the first transaction of i's group, which the executor's
// TL_PAR workers keep on one worker (import.tl imp_px_gid).
const NBP_HT = 131072;
const NBP_HKB = 3145728;        // 24 x NBP_HT
const NBP_UN = 65536;           // nodes: 2 x PR_MAXTX
const NBP_GDIV = 64;
var nbp_hk: [u8; NBP_HKB];      // NBP_HT x 24: address
var nbp_hg: [u64; NBP_HT];      // generation
var nbp_hn: [u64; NBP_HT];      // node
var nbp_gen: u64;
var nbp_up: [u64; NBP_UN];      // union-find parent
var nbp_usz: [u64; NBP_UN];     // ... group size (transactions)
var nbp_ufst: [u64; NBP_UN];    // ... first transaction + 1
var nbp_nn: u64;
var nbp_snd: [u64; PR_MAXTX];   // the sender's node
var nbp_rnd: [u64; PR_MAXTX];   // the recipient's node + 1 (0 none)
var nbp_gid: [u64; PR_MAXTX];
var nbp_rc: [u8; 32];           // scratch: a recipient

// The node of address a20 (made when new).
@span(a20, 20) fn nbp_node(a20: u64) -> u64 {
    let x = wmul(load64(a20) ^ load64(a20 + 8) ^ load64(a20 + 12), 0x9E3779B97F4A7C15);
    let i = x >> 47;
    let it = 0;
    while it < NBP_HT fuel NBP_HT {
        it = it + 1;
        let e = mem_sl(bufaddr(nbp_hk), NBP_HKB, 24 * i, 24);
        if nbp_hg[i] != nbp_gen {
            nbp_hg[i] = nbp_gen;
            hd_copy(e, a20, 20);
            let n = nbp_nn;
            if n >= NBP_UN {
                rt_fatal(99);
                return 0;
            }
            nbp_nn = n + 1;
            nbp_hn[i] = n;
            nbp_up[n] = n;
            nbp_usz[n] = 0;
            nbp_ufst[n] = 0;
            return n;
        }
        if load64(e) == load64(a20) && load64(e + 8) == load64(a20 + 8) && load64(e + 12) == load64(a20 + 12) {
            return nbp_hn[i];
        }
        i = (i + 1) & (NBP_HT - 1);
    }
    return 0;
}

fn nbp_find(x: u64) -> u64 {
    if x >= NBP_UN {
        rt_fatal(99);
        return 0;
    }
    let r = x;
    let it = 0;
    while it < 65536 fuel 65536 {
        it = it + 1;
        let p = nbp_up[r];
        if p == r {
            break;
        }
        if p >= NBP_UN {
            rt_fatal(99);
            return 0;
        }
        r = p;
    }
    let y = x;
    it = 0;
    while it < 65536 fuel 65536 {
        it = it + 1;
        let n = nbp_up[y];
        if n == r {
            break;
        }
        if n >= NBP_UN {
            rt_fatal(99);
            return 0;
        }
        nbp_up[y] = r;
        y = n;
    }
    return r;
}

// One RLP item at p (a string or a list header's whole item): its end, 0
// when malformed.
@span(b, n) fn nbp_skip(b: u64, n: u64, p: u64) -> u64 {
    if p >= n {
        return 0;
    }
    let c = load8(b + p);
    if c < 0x80 {
        return p + 1;
    }
    if c <= 0xb7 {
        return p + 1 + c - 0x80;
    }
    if c <= 0xbf {
        let ll = c - 0xb7;
        let l = 0;
        let i = 0;
        while i < ll fuel 8 {
            let q = p + 1 + i;
            if q >= n {
                return 0;
            }
            l = wadd(wmul(l, 256), load8(b + q));
            i = i + 1;
        }
        return wadd(p + 1 + ll, l);
    }
    return 0;
}

// The recipient of a type-2 transaction calling transfer(address,uint256)
// into nbp_rc: 1, else 0.
@span(raw, len) fn nbp_rcp(raw: u64, len: u64) -> u64 {
    if len < 80 || load8(raw) != 2 {
        return 0;
    }
    let p = 1;
    let b = load8(raw + 1);
    if b >= 0xf8 {
        p = 2 + b - 0xf7;
    } else if b >= 0xc0 {
        p = 2;
    } else {
        return 0;
    }
    let f = 0;
    while f < 5 fuel 5 {
        p = nbp_skip(raw, len, p);
        if p == 0 {
            return 0;
        }
        f = f + 1;
    }
    if p > len || len - p < 21 {
        return 0;
    }
    if load8(mem_sl(raw, len, p, 21)) != 0x94 {
        return 0;
    }
    let q = nbp_skip(raw, len, p + 21);         // value
    if q == 0 || q > len || len - q < 70 {
        return 0;
    }
    let s = mem_sl(raw, len, q, 70);
    if load8(s) != 0xb8 || load8(s + 1) != 68 {
        return 0;
    }
    if load8(s + 2) != 0xa9 || load8(s + 3) != 0x05 || load8(s + 4) != 0x9c || load8(s + 5) != 0xbb {
        return 0;
    }
    hd_copy(bufaddr(nbp_rc), s + 18, 20);
    return 1;
}

fn nbp_groups() -> u64 {
    nbp_gen = wadd(nbp_gen, 1);
    nbp_nn = 0;
    let n = pr_nsel;
    if n > PR_MAXTX {
        rt_fatal(99);
        return 0;
    }
    let cap = n / NBP_GDIV;
    if cap < 64 {
        cap = 64;
    }
    let i = 0;
    while i < n fuel PR_MAXTX {
        let s = pr_sel[i];
        if s >= MP_N {
            rt_fatal(99);
            return 0;
        }
        let a = nbp_node(pr_from_at(s));
        let ra = nbp_find(a);
        if ra >= NBP_UN {
            rt_fatal(99);
            return 0;
        }
        nbp_usz[ra] = wadd(nbp_usz[ra], 1);
        nbp_snd[i] = a;
        nbp_rnd[i] = 0;
        let ln = mp_len[s];
        if nbp_rcp(mp_raw_of(s, ln), ln) == 1 {
            let b = nbp_node(bufaddr(nbp_rc));
            nbp_rnd[i] = wadd(b, 1);
            let rb = nbp_find(b);
            if rb >= NBP_UN {
                rt_fatal(99);
                return 0;
            }
            let za = nbp_usz[ra];
            let zb = nbp_usz[rb];
            if ra != rb && wadd(za, zb) <= cap {
                if za < zb {
                    nbp_up[ra] = rb;
                    nbp_usz[rb] = wadd(zb, za);
                } else {
                    nbp_up[rb] = ra;
                    nbp_usz[ra] = wadd(za, zb);
                }
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < n fuel PR_MAXTX {
        let r = nbp_find(nbp_snd[i]);
        if r >= NBP_UN {
            rt_fatal(99);
            return 0;
        }
        if nbp_ufst[r] == 0 {
            nbp_ufst[r] = i + 1;
        }
        nbp_gid[i] = wsub(nbp_ufst[r], 1);
        i = i + 1;
    }
    return 0;
}

// Selector: pr_sel into selection slot k.
fn nbp_put(k: u64) -> u64 {
    let sel = nbp_sel(k);
    let b = (k % NBP_D) * PR_MAXTX;
    let n = pr_nsel;
    if n > PR_MAXTX {
        exit(72);
    }
    let p = 64;
    let i = 0;
    while i < n fuel PR_MAXTX {
        let s = pr_sel[i];
        if s >= MP_N {
            rt_fatal(99);
            return 0;
        }
        let ln = mp_len[s];
        if p > NBP_SEL || ln > NBP_SEL || NBP_SEL - p < 40 + ln {
            exit(72);
        }
        let e = mem_sl(sel, NBP_SEL, p, 40);
        store64(e, ln);
        hd_copy(e + 8, pr_from_at(s), 20);
        store64(e + 32, 0);
        if nbp_grp == 1 {
            store64(e + 32, nbp_gid[i]);
        }
        mem_copy(mem_sl(sel, NBP_SEL, p + 40, ln), mp_raw_of(s, ln), ln);
        p = p + 40 + (ln + 7) / 8 * 8;
        nbp_ls[b + i] = s;
        i = i + 1;
    }
    store64(sel, n);
    return 0;
}

// The selector process: never returns.
fn nbp_selector(bms: u64, feed: u64, nw: u64, maxb: u64, ts0: u64) -> ! {
    imp_pdeath(nbp_ppid);               // PR_SET_PDEATHSIG, SIGKILL
    let h = nbp_m();
    if nw > 0 {
        rcw_start(nw);
    }
    mp_now = imp_now_ms();
    if feed == 0 {
        nb_feed(NB_TXN);
    } else {
        nb_feed(feed);
    }
    rcw_dispatch();
    rcw_drain();
    let sent = 0;
    let applied = 0;
    let fin = 0;
    let t_admit = 0;
    let t_rec = 0;
    let t_cls = 0;
    let t_lres = 0;
    let t_merge = 0;
    let t_apply = 0;
    let t_wait = 0;
    let t_busy = 0;
    let t_grp = 0;
    store64(h + 48, nb_us());
    let it = 0;
    while it < 100000000000 fuel 100000000000 {
        it = it + 1;
        if load64(h + 32) == 1 {
            break;
        }
        let w0 = nb_us();
        let did = 0;
        let na = 0;
        while na < NBP_D && applied < load64(h + 8) fuel NBP_D {
            na = na + 1;
            nbp_apply(applied);
            applied = wadd(applied, 1);
            store64(h + 16, applied);
            did = 1;
        }
        let w1 = nb_us();
        if did == 1 {
            t_apply = wadd(t_apply, wsub(w1, w0));
        }
        if fin == 1 {
            if applied == sent {
                break;
            }
            nbp_nap(50000);
            t_wait = wadd(t_wait, wsub(nb_us(), w1));
            continue;
        }
        if maxb > 0 && sent >= maxb {
            fin = 1;
            store64(h + 24, 1);
            continue;
        }
        if wsub(sent, applied) >= NBP_AHEAD {
            nbp_nap(50000);
            t_wait = wadd(t_wait, wsub(nb_us(), w1));
            continue;
        }
        let ta = nb_us();
        let tb = ta;
        rcw_dispatch();
        let tc = nb_us();
        let n = pr_pipe_select(wadd(ts0, wmul(wadd(sent, 1), bms)), wadd(sent, 1));
        let td = nb_us();
        t_admit = wadd(t_admit, wsub(tb, ta));
        t_rec = wadd(t_rec, wsub(tc, tb));
        t_cls = wadd(t_cls, pr_stg[PR_G_CLS]);
        t_lres = wadd(t_lres, pr_stg[PR_G_LRES]);
        t_merge = wadd(t_merge, pr_stg[PR_G_MERGE]);
        if n == 0 {
            if sent == applied && nb_more() == 0 {
                fin = 1;
                store64(h + 24, 1);
                continue;
            }
            if sent == applied {
                // nothing selectable and nothing in flight: more arrivals
                mp_now = imp_now_ms();
                if feed == 0 {
                    nb_feed(NB_TXN);
                } else {
                    nb_feed(feed);
                }
                rcw_dispatch();
                rcw_drain();
            }
            nbp_nap(50000);
            t_wait = wadd(t_wait, wsub(nb_us(), td));
            continue;
        }
        let tg0 = nb_us();
        if nbp_grp == 1 {
            nbp_groups();
        }
        t_grp = wadd(t_grp, wsub(nb_us(), tg0));
        nbp_put(sent);
        let sh = nbp_sel(sent);
        store64(sh + 8, pr_stg[PR_G_CLS]);
        store64(sh + 16, pr_stg[PR_G_LRES]);
        store64(sh + 24, pr_stg[PR_G_MERGE]);
        store64(sh + 32, wsub(td, tc));
        store64(sh + 40, wsub(w1, w0));
        sent = wadd(sent, 1);
        store64(h, sent);
        // the arrivals of the block after it, which the recovery workers
        // recover while this one executes (the first time, before)
        let tf = nb_us();
        mp_now = imp_now_ms();
        if feed == 0 {
            nb_feed(NB_TXN);
        } else {
            nb_feed(feed);
        }
        let tg = nb_us();
        rcw_dispatch();
        if sent == 1 {
            rcw_drain();
        }
        t_admit = wadd(t_admit, wsub(tg, tf));
        t_busy = wadd(t_busy, wsub(nb_us(), ta));
    }
    store64(h + 64, t_admit);
    store64(h + 72, t_rec);
    store64(h + 80, t_cls);
    store64(h + 88, t_lres);
    store64(h + 96, t_merge);
    store64(h + 104, t_apply);
    store64(h + 112, t_wait);
    store64(h + 120, vt_n_rcw_hit);
    store64(h + 128, wadd(wsub(nb_n, nb_used), mp_live));
    store64(h + 136, wadd(t_busy, t_apply));
    store64(h + 144, t_grp);
    store64(h + 24, 1);
    store64(h + 40, 1);
    syscall6(231, 0, 0, 0, 0, 0, 0);
    return 0;
}

// ---- deferred sealing (seal 1) ----
// With seal 1 (bench.sh SEAL=1) a third process, the sealer, forked from
// the executor before the first block, takes each block's roots, seal and
// finalization off the executor (node/propose.tl pr_dk, node/import.tl
// imp_b_defer). The executor builds block n + 1 while the sealer seals n:
// it executes, stages its receipts in the sealer's ring (nbk_rq) and seals
// a provisional block (zero roots: its own chain of digests), and the
// write set it already leaves in the result slot for the selector goes to
// the sealer as well. The sealer applies that write set to its copy of the
// state (ovl_load, as the selector does), computes the state root, the
// receipts root and bloom (node/import.tl imp_rq_roots) and the
// transactions root, seals the real block on its own tip exactly as the
// executor did before (pr_seal, then vt_node_finalized), prints the chain
// with chain 1, and publishes the block's digest, which the executor puts
// in its BLOCKHASH ring and takes as the parent hash of the next block it
// builds (pr_dk_sync), waiting for it only before sealing (pr_dk_fix). The
// sealer is thus at most one block behind, which keeps the four slots of
// each ring safe. Mapping: NBK_HDR bytes of header (0 blocks published, 8
// the last block sealed, 16 the executor is done, 24 the sealer exited, 32
// blocks it could not seal, 40 blocks pr_seal verified by executing them
// (not expected), 64.. its stage times; per ring slot at 1024 + 64 k the
// receipts' count and bytes and the block's gas; the digests at
// node/propose.tl PR_DK_H), then the receipts ring (NBP_D x IMP_RQ_CAP).
const NBK_HDR = 16384;
var nbs: u64;                   // PR_DK_MAP shared bytes: node/propose.tl's pr_dk
var nbk_ppid: u64;              // the executor, the sealer's parent

@span(return, PR_DK_MAP) fn nbs_m() -> u64 { if nbs == 0 { exit(95); } return nbs; }

var nbk_on: u64;
var nbk_retry: u64;
// Fuzzing the provisional chain (tests/node/build_bench): NB_SEAL_LAG=<us>
// naps the sealer up to that long (drawn from NB_SEAL_SEED) before each
// block, so the executor builds on provisional parents more often;
// NB_SEAL_KILL=<n> makes the sealer exit as a crash would (no exit flag,
// no figures) before sealing block n; NB_SEAL_BAD=<n> makes it fail to seal
// block n; NB_REORG=<k> gives up every k-th provisional block the executor
// built for a sibling on the same parent with half its transactions (the
// rest cut, back to the selector).
var nbk_lag: u64;
var nbk_kill: u64;
var nbk_badb: u64;
var nbk_reorg: u64;
var nbk_reorgs: u64;
var nbk_rng: u64;
var nb_ek1: [u8; 16] = "NB_SEAL_LAG=";
var nb_ek2: [u8; 16] = "NB_SEAL_KILL=";
var nb_ek3: [u8; 16] = "NB_SEAL_BAD=";
var nb_ek4: [u8; 16] = "NB_REORG=";
var nb_ek5: [u8; 16] = "NB_SEAL_SEED=";
// NB_BUILD_MS=<ms>: each build has the validator's deadline (propose.tl
// vt_build_ms: the time-fitted selection cap and the execution's cut), so
// the blocks show how many transactions a deadline holds (0: none).
var nb_ek6: [u8; 16] = "NB_BUILD_MS=";
var nb_bdl: u64;
// NB_DECOY=<k> (sequential loop): before every k-th block, a decoy built on
// the same parent in another view (its number + NB_DECOY_VIEW), as a
// nullified view's proposal: kept verified, never finalized, so the real
// proposal after it carries the same transactions; the RESULT line adds
// dcy=<decoys built>. Under the pipelined propose (drivers/node_build_pipe.tl)
// the decoy takes the block executed ahead, and the real proposal drops
// the next one, executed on the decoy (node/pipe.tl's drop path).
const NB_DECOY_VIEW = 1000000000;
// NB_MAXTX=<n> (sequential loop): each build seals after n executed
// transactions (propose.tl vt_build_maxtx: the rest cut, left for the
// next blocks), a per-block cap that holds whatever the clock does.
var nb_ek8: [u8; 16] = "NB_MAXTX=";
var nb_maxtx: u64;
var nb_ek7: [u8; 16] = "NB_DECOY=";
var nb_decoy: u64;
var nb_ndecoy: u64;
// NB_EXTRA=<k> (sequential loop): every k-th block's proposal carries
// NB_XN bytes of header extra data (made from its number: a stand-in for
// a validator's DKG dealer log, which execution never reads below an
// epoch's boundary), as node/val_glue.tl's node_propose gives it; under
// the pipelined propose (drivers/node_build_pipe.tl: node/pipe.tl's
// pp_xok) the pipeline carries it in the header it seals.
var nb_ek9: [u8; 16] = "NB_EXTRA=";
var nb_extra: u64;
const NB_XN = 300;
var nb_xd: [u8; 300];

// nb_xd: block num's extra data.
fn nb_xfill(num: u64) -> u64 {
    let i = 0;
    while i < NB_XN fuel NB_XN {
        nb_xd[i] = wadd(i * 7, num) & 255;
        i = i + 1;
    }
    return 0;
}

fn nbk_rand() -> u64 {
    let x = nbk_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    nbk_rng = x;
    return x;
}

@span(return, IMP_RQ_CAP) fn nbk_rq(k: u64) -> u64 {
    return mem_sl(nbs_m(), PR_DK_MAP, NBK_HDR + (k % NBP_D) * IMP_RQ_CAP, IMP_RQ_CAP);
}

@span(return, 64) fn nbk_slot(k: u64) -> u64 {
    return mem_sl(nbs_m(), PR_DK_MAP, 1024 + 64 * (k % NBP_D), 64);
}

// Sealer: the transactions block k included (selection k's entries its
// result marks 1), in order, as pr_sel.
fn nbk_fill(k: u64) -> u64 {
    let sel = nbp_sel(k);
    let res = nbp_res(k);
    let n = load64(sel);
    if n > PR_MAXTX {
        rt_fatal(99);
        return 0;
    }
    let p = 64;
    let i = 0;
    let j = 0;
    while i < n fuel PR_MAXTX {
        let len = nb_ld(sel, NBP_SEL, p);
        if len > NBP_SEL || p > NBP_SEL || NBP_SEL - p < 40 + len {
            rt_fatal(99);                // nbp_selector keeps every entry inside the selection
            return 0;
        }
        if load8(res + 64 + i) == 1 {
            if j >= PR_MAXTX {
                rt_fatal(99);
                return 0;
            }
            mp_raw[j] = mem_sl(sel, NBP_SEL, p + 40, len);
            mp_cap[j] = len;             // mp_raw_of: the entry's bytes, inside the selection
            mp_len[j] = len;
            mp_strk[j] = 0;
            pr_sel[j] = j;
            j = j + 1;
        }
        p = p + 40 + (len + 7) / 8 * 8;
        i = i + 1;
    }
    pr_nsel = j;
    return j;
}

// The sealer process: never returns.
@grant(build) fn nbk_sealer(bms: u64, ts0: u64) -> u64 {
    imp_pdeath(nbk_ppid);               // PR_SET_PDEATHSIG, SIGKILL
    let h = nbs_m();
    imp_b_defer = 0;
    pr_dk = 0;
    pr_body_ok = 1;
    let par = nd_alloc(64);
    let out = nd_alloc(64);
    let k = 0;
    let t = nd_alloc(80);
    let bad = 0;
    let slow = 0;
    let it = 0;
    while it < 100000000000 fuel 100000000000 {
        it = it + 1;
        let w0 = nb_us();
        let iw = 0;
        while iw < 18446744073709551615 && load64(h) <= k && load64(h + 16) == 0 fuel 18446744073709551615 {
            iw = iw + 1;
            nbp_nap(20000);
        }
        if load64(h) <= k {
            break;
        }
        let num = wadd(k, 1);
        if nbk_kill == num {
            syscall6(231, 9, 0, 0, 0, 0, 0);
        }
        let lag = nbk_lag;
        if lag > 0 {
            nbp_nap(wmul(1000, nbk_rand() % lag));
        }
        let t0 = nb_us();
        store64(t + 56, wadd(load64(t + 56), wsub(t0, w0)));
        let ts = wadd(ts0, wmul(num, bms));
        if ts <= imp_p_ms {
            ts = wadd(imp_p_ms, 1);
        }
        let res = nbp_res(k);
        let sl = nbk_slot(k);
        let ok = 0;
        vt_init();
        pr_init();
        hd_copy(par, bufaddr(vt_tip), 32);
        if pr_at_parent(par, ts) == 0 {
            nbk_fill(k);
            let wl = load64(res + 16);
            @ignore("any failed step leaves ok 0") if wl <= NBP_WS && vpl_state_begin_block(num, 0) == IfRes.Ok && ovl_load(mem_sl(res, NBP_RES, 64 + PR_MAXTX, wl), wl) == IfRes.Ok {
                ok = 1;
            }
        }
        if nbk_badb == num {
            ok = 0;
        }
        let t1 = nb_us();
        if ok == 1 && state_root(bufaddr(pr_sr)) != IfRes.Ok {
            ok = 0;
        }
        let t2 = nb_us();
        if ok == 1 && imp_rq_roots(nbk_rq(k), load64(sl), bufaddr(pr_rr), bufaddr(pr_bl)) != 0 {
            ok = 0;
        }
        pr_gas = load64(sl + 16);
        let t3 = nb_us();
        pr_skipped = 0;
        imp_exec_reached = 0;
        if ok == 1 && pr_root(ts, num) != 0 {
            ok = 0;
        }
        let t4 = nb_us();
        let ns = vt_n_self;
        if ok == 1 && pr_seal(par, ts, num, out) != 1 {
            ok = 0;
        }
        if ok == 1 && vt_n_self == ns {
            slow = wadd(slow, 1);
        }
        let t5 = nb_us();
        if ok == 1 && nb_chain == 1 {
            let pl = pr_p;
            if pl > PR_CAP {
                px_exit(70);
                return 0;
            }
            put('B'); put(' '); put_num(num); put(' '); nb_hex(out, 32); put(' '); put('0'); put('\n');
            put('R'); put(' '); nb_hex(pr_bufm(), pl); put('\n');
            flush();
        }
        if ok == 1 && nb_chain == 2 {
            let kl = pr_p;
            if kl > PR_CAP {
                px_exit(70);
                return 0;
            }
            nb_keep(num, out, pr_bufm(), kl);
        }
        if ok == 1 && nb_chain != 1 {
            nb_hline(num, out);
            flush();
        }
        let t6 = nb_us();
        if ok == 1 {
            vt_node_finalized(out, 0, num, 0, 0);
            if mem_eq(bufaddr(vt_tip), out, 32) == 0 {
                ok = 0;
            }
        }
        let t7 = nb_us();
        if ok == 0 {
            // published as failed, never as sealed: the executor stops on
            // it (node/propose.tl pr_dk_dead), and nothing is sealed past it
            vt_rewind();
            bad = wadd(bad, 1);
            store64(h + 32, bad);
            break;
        }
        store64(t, wadd(load64(t), wsub(t1, t0)));
        store64(t + 8, wadd(load64(t + 8), wsub(t2, t1)));
        store64(t + 16, wadd(load64(t + 16), wsub(t3, t2)));
        store64(t + 24, wadd(load64(t + 24), wsub(t4, t3)));
        store64(t + 32, wadd(load64(t + 32), wsub(t5, t4)));
        store64(t + 40, wadd(load64(t + 40), wsub(t7, t6)));
        store64(t + 48, wadd(load64(t + 48), wsub(t6, t5)));
        store64(t + 64, wadd(load64(t + 64), wsub(t7, t0)));
        hd_copy(mem_sl(h, PR_DK_MAP, PR_DK_H + 32 * (num % 256), 32), out, 32);
        store64(h + 32, bad);
        store64(h + 40, slow);
        store64(h + 8, num);
        k = wadd(k, 1);
    }
    let i = 0;
    while i < 9 fuel 16 {
        store64(h + 64 + 8 * i, load64(t + 8 * i));
        i = i + 1;
    }
    flush();
    store64(h + 24, 1);
    syscall6(231, 0, 0, 0, 0, 0, 0);
    return 0;
}

// Executor: selection k's bytes and senders into its own mempool slots
// (no hashing, no recovery) as pr_sel, with its conflict groups (pipe 2):
// the number selected.
fn nbp_fill(k: u64) -> u64 {
    let sel = nbp_sel(k);
    let n = load64(sel);
    if n > PR_MAXTX {
        rt_fatal(99);
        return 0;
    }
    let p = 64;
    let i = 0;
    while i < n fuel PR_MAXTX {
        let len = nb_ld(sel, NBP_SEL, p);
        if len > NBP_SEL || p > NBP_SEL || NBP_SEL - p < 40 + len {
            rt_fatal(99);                // nbp_selector keeps every entry inside the selection
            return 0;
        }
        let e = mem_sl(sel, NBP_SEL, p, 40);
        hd_copy(pr_from_at(i), e + 8, 20);
        if imp_px_gid != 0 {
            mem_st64(ipx_gidm(), IMP_MAX_TX, i, load64(e + 32));
        }
        mp_raw[i] = mem_sl(sel, NBP_SEL, p + 40, len);
        mp_cap[i] = len;                 // mp_raw_of: the entry's bytes, inside the selection
        mp_len[i] = len;
        mp_strk[i] = 0;
        mp_st[i] = MpState.Ok;                // classified by the selector: pr_hints passes its sender
        pr_hs[i] = 1;
        pr_out[i] = 0;
        pr_sel[i] = i;
        p = p + 40 + (len + 7) / 8 * 8;
        i = i + 1;
    }
    pr_nsel = n;
    if nbp_grp == 1 {
        imp_px_gn = n;
    }
    return n;
}

// Executor: the block of selection seq (filled) on the tip, at out; built
// again once the sealer gave the parent's real hash when it read that hash
// before (k_retry). 1, else 0.
@span(bh, 32, out, 32) fn nbp_build(seq: u64, num: u64, ts: u64, bh: u64, out: u64) -> u64 {
    hd_copy(bh, bufaddr(vt_tip), 32);
    let pr = pr_pipe_build(bh, num, ts, out);
    if pr != 1 && nbk_on == 1 && (if_bh_miss == 1 || tp_bh_hit == 1) {
        let h = nbs_m();
        let iw = 0;
        while iw < 18446744073709551615 && wadd(load64(h + 8), 1) < num fuel 18446744073709551615 {
            iw = iw + 1;
            if pr_dk_dead() == 1 {
                vt_propose_code = PR_E_SEALER;
                return 0;
            }
            nbp_nap(20000);
        }
        nbp_fill(seq);
        hd_copy(bh, bufaddr(vt_tip), 32);
        nbk_retry = wadd(nbk_retry, 1);
        pr = pr_pipe_build(bh, num, ts, out);
    }
    return pr;
}

// The executor (this process) over the selector's selections: the summary
// as the sequential loop prints it, with total_us the time from the first
// selection to the last block's finalization.
fn nb_pipe(bms: u64, feed: u64, nw: u64, maxb: u64, ts0: u64) -> u64 {
    // MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE
    nbp = nd_mmap_shared(NBP_MAP);
    flush();
    nbp_ppid = nd_getpid();
    let pid = nd_fork();
    if pid == 0 {
        nbp_selector(bms, feed, nw, maxb, ts0);
    }
    if pid > 18446744073709547520 {
        px_exit(70);
    }
    mp_on = 0;                  // the selector's mempool: blocks drop nothing here
    sf_ws_code = 1;             // the selector reads nonces and balances, never code
    if nbk_on == 1 {
        pr_dk_open();               // NBK_HDR + NBP_D * IMP_RQ_CAP bytes (node/propose.tl PR_DK_MAP)
        nbs = pr_dk;
        hd_copy(mem_sl(nbs_m(), PR_DK_MAP, PR_DK_H, 32), bufaddr(vt_tip), 32);   // block 0's (built before the forks)
        flush();
        nbk_ppid = nd_getpid();
        let kp = nd_fork();
        if kp == 0 {
            nbk_sealer(bms, ts0);
        }
        if kp > 18446744073709547520 {
            px_exit(70);
        }
        pr_dk_pid = kp;
        pr_dk_bh = 0;
        imp_b_defer = 1;
    }
    let h = nbp_m();
    let bh = nd_alloc(64);
    let out = nd_alloc(64);
    let num = 0;
    let seq = 0;
    let t_wait = 0;
    let t_fill = 0;
    let t_prop = 0;
    let t_exec = 0;
    let t_root = 0;
    let t_seal = 0;
    let t_dump = 0;
    let t_fin = 0;
    let ntx = 0;
    let built = 0;
    let bad = 0;
    let maxtx = 0;
    let tend = 0;
    let empty = 0;
    let it = 0;
    while it < 1000000 fuel 1000000 {
        it = it + 1;
        if maxb > 0 && num >= maxb {
            break;
        }
        if empty >= 8 {
            // selections that build nothing (every transaction struck)
            bad = wadd(bad, 1);
            put('n'); put('b'); put(' '); put('f'); put('a'); put('i'); put('l');
            nb_kv('b', 'l', 'k', num);
            nb_kv('e', 'm', 'p', empty);
            put('\n');
            break;
        }
        let ta = nb_us();
        let stop = 0;
        let iw = 0;
        while iw < 18446744073709551615 && load64(h) <= seq fuel 18446744073709551615 {
            iw = iw + 1;
            if load64(h + 24) == 1 && load64(h) <= seq {
                stop = 1;
                break;
            }
            nbp_nap(50000);
        }
        if stop == 1 {
            break;
        }
        let tb = nb_us();
        let sel = nbp_sel(seq);
        let n = nbp_fill(seq);
        if n > PR_MAXTX {
            px_exit(99);
            return 0;
        }
        num = wadd(num, 1);
        let tc = nb_us();
        if nbk_on == 1 {
            imp_rq_buf = nbk_rq(seq);
        }
        let pr = nbp_build(seq, num, wadd(ts0, wmul(num, bms)), bh, out);
        let ro = nbk_reorg;
        if pr == 1 && ro > 0 && num % ro == 0 && pr_nsel > 1 {
            let mx = vt_build_maxtx;
            vt_build_maxtx = pr_nsel / 2;
            nbp_fill(seq);
            nbk_reorgs = wadd(nbk_reorgs, 1);
            pr = nbp_build(seq, num, wadd(ts0, wmul(num, bms)), bh, out);
            vt_build_maxtx = mx;
        }
        let td = nb_us();
        if pr != 1 {
            bad = wadd(bad, 1);
            put('n'); put('b'); put(' '); put('f'); put('a'); put('i'); put('l');
            nb_kv('b', 'l', 'k', num);
            nb_kv('c', 'o', 'd', vt_propose_code);
            put('\n');
            flush();
            break;
        }
        let k = pr_nsel;
        if k > PR_MAXTX {
            px_exit(99);
            return 0;
        }
        if k == 0 {
            empty = empty + 1;
        } else {
            empty = 0;
        }
        let res = nbp_res(seq);
        let i = 0;
        while i < n fuel PR_MAXTX {
            // struck (0) only when this build's pr_strike struck it (its
            // mp_strk, 0 from nbp_fill): one it kept, above its sender's
            // nonce (#573), goes back like a cut one, and the selector,
            // which owns the mempool, keeps it too
            let f = 0;
            if i >= imp_b_cut || mp_strk[i] == 0 {
                f = 2;
            }
            store8(res + 64 + i, f);
            i = i + 1;
        }
        i = 0;
        while i < k fuel PR_MAXTX {
            let si = pr_sel[i];
            if si >= PR_MAXTX {
                px_exit(99);
                return 0;
            }
            store8(res + 64 + si, 1);
            i = i + 1;
        }
        let wl = ovl_dump(out, mem_sl(res, NBP_RES, 64 + PR_MAXTX, NBP_WS), NBP_WS);
        if wl == 18446744073709551615 {
            bad = wadd(bad, 1);
            put('n'); put('b'); put(' '); put('f'); put('a'); put('i'); put('l');
            nb_kv('b', 'l', 'k', num);
            nb_kv('w', 's', 0, 1);

            put('\n');
            flush();
            break;
        }
        store64(res + 8, n);
        store64(res + 16, wl);
        store64(res, 1);
        if nbk_on == 1 {
            let sl = nbk_slot(seq);
            store64(sl, imp_rq_cnt);
            store64(sl + 8, imp_rq_n);
            store64(sl + 16, pr_gas);
            store64(nbs_m(), wadd(seq, 1));
        }
        seq = wadd(seq, 1);
        store64(h + 8, seq);
        let te = nb_us();
        let len = pr_p;
        if len > PR_CAP {
            px_exit(70);
            return 0;
        }
        if nb_chain == 1 && nbk_on == 0 {
            put('B'); put(' '); put_num(num); put(' '); nb_hex(out, 32); put(' '); put('0'); put('\n');
            put('R'); put(' '); nb_hex(pr_bufm(), len); put('\n');
        }
        if nb_chain == 2 && nbk_on == 0 {
            nb_keep(num, out, pr_bufm(), len);
        }
        if nb_chain != 1 && nbk_on == 0 {
            nb_hline(num, out);
        }
        let tf0 = nb_us();
        vt_node_finalized(out, 0, num, 0, 0);
        let tf = nb_us();
        tend = tf;
        if mem_eq(bufaddr(vt_tip), out, 32) == 0 {
            bad = wadd(bad, 1);
        } else {
            built = wadd(built, 1);
        }
        let root = pr_stg[PR_G_ROOT];
        let ex = wmul(pr_ms_exec, 1000);
        if ex > root {
            ex = ex - root;
        } else {
            ex = 0;
        }
        t_wait = wadd(t_wait, wsub(tb, ta));
        t_fill = wadd(t_fill, wsub(tc, tb));
        t_prop = wadd(t_prop, wsub(td, tc));
        t_exec = wadd(t_exec, ex);
        t_root = wadd(t_root, root);
        t_seal = wadd(t_seal, pr_stg[PR_G_SEAL]);
        t_dump = wadd(t_dump, wsub(te, td));
        t_fin = wadd(t_fin, wsub(tf, tf0));
        ntx = wadd(ntx, k);
        nb_gas = wadd(nb_gas, pr_gas);
        if k > maxtx {
            maxtx = k;
        }
        if num >= 1 && num <= NB_BN {
            nb_bt[num - 1] = k;
        }
        if nb_chain != 1 {
            put('n'); put('b'); put(' '); put('p'); put(' ');
            nb_kv('b', 'l', 'k', num);
            nb_kv('t', 'x', 's', k);
            nb_kv('g', 'a', 's', pr_gas);
            nb_kw(32, wsub(tb, ta));
            nb_kw(33, wsub(tc, tb));
            nb_kw(2, wsub(td, tc));
            nb_kw(6, ex);
            nb_kw(7, root);
            nb_kw(8, pr_stg[PR_G_SEAL]);
            nb_kw(34, wsub(te, td));
            nb_kw(9, wsub(tf, tf0));
            nb_kv('s', 'c', 'l', load64(sel + 8));
            nb_kv('s', 'l', 'r', load64(sel + 16));
            nb_kv('s', 'm', 'g', load64(sel + 24));
            nb_kv('s', 's', 'e', load64(sel + 32));
            nb_kv('s', 'a', 'p', load64(sel + 40));
            put('\n');
            flush();
        }
    }
    // the sealer's last blocks (the run ends when the last one is sealed)
    let ksealed = 0;
    if nbk_on == 1 {
        let ks = nbs_m();
        store64(ks + 16, 1);
        let tk = nb_us();
        let iw = 0;
        while iw < 18446744073709551615 && load64(ks + 24) == 0 && nb_us() < wadd(tk, 600000000) fuel 18446744073709551615 {
            iw = iw + 1;
            if pr_dk_dead() == 1 {
                break;
            }
            nbp_nap(20000);
        }
        tend = nb_us();
        ksealed = load64(ks + 8);
        if ksealed != num || load64(ks + 32) != 0 {
            bad = wadd(bad, 1);
        }
    }
    // the selector's figures
    store64(h + 32, 1);
    let tw = nb_us();
    let iw = 0;
    while iw < 18446744073709551615 && load64(h + 40) == 0 && nb_us() < wadd(tw, 10000000) fuel 18446744073709551615 {
        iw = iw + 1;
        nbp_nap(100000);
    }
    let t0 = load64(h + 48);
    let total = 1;
    if tend > t0 {
        total = tend - t0;
    }
    let p50 = nb_p50(num);
    let tsel = wadd(wadd(load64(h + 80), load64(h + 88)), load64(h + 96));
    put('R'); put('E'); put('S'); put('U'); put('L'); put('T');
    nb_kw(40, 1 + nbp_grp);
    nb_kw(11, num);
    nb_kw(12, ntx);
    nb_kw(13, nb_gas);
    nb_kw(14, built);
    let ok = 0;
    if bad == 0 && built == num && num > 0 {
        ok = 1;
    }
    nb_kw(15, ok);
    nb_kw(16, total);
    nb_kw(17, nb_div(wmul(ntx, 1000000), total));
    nb_kw(18, nb_div(nb_gas, total));
    nb_kw(19, nb_rate(ntx, wadd(load64(h + 64), load64(h + 72))));
    nb_kw(20, nb_rate(ntx, tsel));
    nb_kw(21, nb_rate(ntx, t_exec));
    nb_kw(22, nb_rate(ntx, t_root));
    nb_kw(23, nb_rate(ntx, t_seal));
    nb_kw(24, nb_rate(ntx, t_fin));
    nb_kw(25, nb_sat(t_prop, wadd(wadd(t_exec, t_root), t_seal)));
    nb_kw(26, p50);
    nb_kw(27, maxtx);
    nb_kw(35, t_wait);
    nb_kw(36, load64(h + 112));
    nb_kw(41, load64(h + 136));
    nb_kw(37, nb_rate(ntx, load64(h + 104)));
    nb_kw(38, nb_rate(ntx, t_fill));
    nb_kw(39, nb_rate(ntx, t_dump));
    nb_kv('g', 'r', 'p', load64(h + 144));
    if nbk_on == 1 {
        let kh = nbs_m();
        nb_kw(42, 1);
        nb_kw(43, nb_rate(ntx, load64(kh + 64)));
        nb_kw(44, nb_rate(ntx, load64(kh + 72)));
        nb_kw(45, nb_rate(ntx, load64(kh + 80)));
        nb_kw(46, nb_rate(ntx, load64(kh + 88)));
        nb_kw(47, nb_rate(ntx, load64(kh + 96)));
        nb_kw(48, nb_rate(ntx, load64(kh + 104)));
        nb_kw(49, load64(kh + 120));
        nb_kw(50, load64(kh + 128));
        nb_kw(51, pr_dk_wus);
        nb_kw(52, load64(kh + 40));
        nb_kw(53, nbk_retry);
        nb_kw(54, wsub(wadd(load64(kh + 32), num), ksealed));
        nb_kw(55, nbk_reorgs);
        nb_kw(56, pr_dk_gone);
    }
    nb_kw(28, load64(h + 120));
    nb_kw(29, vt_n_build_skip);
    nb_kw(30, vt_n_build_cut);
    nb_kw(31, load64(h + 128));
    imp_px_summary();
    put('\n');
    flush();
    nb_keep_dump();
    return 0;
}

// Sorts nb_bt's first min(num, NB_BN) blocks (transactions a block): their
// median.
fn nb_p50(num: u64) -> u64 {
    let nbk = num;
    if nbk > NB_BN {
        nbk = NB_BN;
    }
    let a = 1;
    while a < nbk fuel NB_BN {
        let v = nb_bt[a];
        let j = a;
        while j > 0 && nb_bt[j - 1] > v fuel NB_BN {
            nb_bt[j] = nb_bt[j - 1];
            j = j - 1;
        }
        nb_bt[j] = v;
        a = a + 1;
    }
    if nbk > 0 {
        return nb_bt[(nbk - 1) / 2];
    }
    return 0;
}

fn main() -> u64 {
    tempo_schemas();
    raw = nd_alloc(RAW_CAP);
    let bh = nd_alloc(64);
    let out = nd_alloc(64);
    let pa = nd_alloc(64);
    let pb = nd_alloc(64);
    let pc = nd_alloc(1048576);
    nb_one[31] = 1;
    nb_big[19] = 16;                   // 2^100
    nb_tok0[0] = 0x20;
    nb_tok0[1] = 0xc0;
    nb_tok1[0] = 0x20;
    nb_tok1[1] = 0xc0;
    nb_tok1[19] = 1;
    let bms = nb_arg(1, 500);
    let feed = nb_arg(2, 0);
    let nw = nb_arg(3, 0);
    let maxb = nb_arg(4, 0);
    nb_chain = nb_arg(5, 0);
    nb_hold = nb_arg(7, NB_TXN);
    if nb_hold == 0 || nb_hold > NB_TXN {
        nb_hold = NB_TXN;
    }
    nb_txb = nd_alloc(NB_TXB);
    if_txquiet = 1;
    pr_init();
    nb_blk = pr_buf;
    mp_enable();
    let chain = 1337;
    let inited = 0;
    let anchored = 0;
    let it = 0;
    while it < 100000000 fuel 100000000 {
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
        } else if tag == 'F' {
            get_hex(pa, 64);
            nb_fund(pa);
        } else if tag == 'I' {
            get_hex(pa, 64);
            nb_issuer(pa);
        } else if tag == 'X' {
            if anchored == 0 {
                if inited == 0 {
                    px_exit(60);
                }
                nb_ring_fill();              // TL_NB_RING (a test knob)
                prestate_reset();
                let n0 = nb_gen_synth();
                if n0 > NB_G0 {
                    px_exit(60);
                }
                if vt_anchor(bufaddr(nb_g0), n0) != 0 {
                    px_exit(60);
                }
                xe_init();
                anchored = 1;
                if nb_chain == 1 {
                    put('B'); put(' '); put('0'); put(' '); nb_hex(bufaddr(vt_tip), 32); put(' '); put('0'); put('\n');
                    put('R'); put(' '); nb_hex(bufaddr(nb_g0), n0); put('\n');
                }
                if nb_chain == 2 {
                    nb_keep(0, bufaddr(vt_tip), bufaddr(nb_g0), n0);
                }
            }
            // the X lines are the windows' (nb_pull)
            ip = wsub(ip, 1);
            break;
        } else {
            skip_line();
        }
    }
    if anchored == 0 {
        px_exit(60);
    }
    flush();
    nb_pull();
    let pm = nb_arg(6, 0);
    nbk_on = nb_arg(8, 0);
    let ins = nb_arg(10, 0);
    if ins == 1 {
        nb_ins_open();
    }
    nbk_lag = imp_env(bufaddr(nb_ek1), 12, 0);
    nbk_kill = imp_env(bufaddr(nb_ek2), 13, 0);
    nbk_badb = imp_env(bufaddr(nb_ek3), 12, 0);
    nbk_reorg = imp_env(bufaddr(nb_ek4), 9, 0);
    nbk_rng = wadd(wmul(imp_env(bufaddr(nb_ek5), 13, 1), 2654435761), 1);
    nb_bdl = imp_env(bufaddr(nb_ek6), 12, 0);
    nb_decoy = imp_env(bufaddr(nb_ek7), 9, 0);
    nb_maxtx = imp_env(bufaddr(nb_ek8), 9, 0);
    nb_extra = imp_env(bufaddr(nb_ek9), 9, 0);
    // the proposer key from T14: ValidatorConfigV2's first record (node/propose.tl)
    pr_lead_first(wadd(wmul(nb_e_ts, 1000), bms));
    if pm == 1 || pm == 2 {
        if pm == 2 {
            nbp_grp = 1;
        }
        return nb_pipe(bms, feed, nw, maxb, wmul(nb_e_ts, 1000));
    }
    if nw > 0 {
        rcw_start(nw);
    }
    if imp_wm == 1 {
        vpx_init();                    // TL_WARM_BUILD: builds on persistent workers (node/vpx.tl)
    }
    // the first block's arrivals, recovered before it is built
    mp_now = imp_now_ms();
    if feed == 0 {
        nb_feed(NB_TXN);
    } else {
        nb_feed(feed);
    }
    rcw_dispatch();
    rcw_drain();
    let num = 0;
    let ts = wmul(nb_e_ts, 1000);
    let t_admit = 0;
    let t_rec = 0;
    let t_prop = 0;
    let t_cls = 0;
    let t_lres = 0;
    let t_merge = 0;
    let t_exec = 0;
    let t_exec_f = 0;            // pr_us_exec: the exec time in us
    let t_root = 0;
    let t_seal = 0;
    let t_fin = 0;
    let ntx = 0;
    let built = 0;
    let bad = 0;
    let maxtx = 0;
    it = 0;
    while it < 1000000 fuel 1000000 {
        it = it + 1;
        if maxb > 0 && num >= maxb {
            break;
        }
        // the next block's arrivals: posted to the recovery workers, which
        // recover them while this block is built
        let ta = nb_us();
        mp_now = imp_now_ms();
        if feed == 0 {
            nb_feed(NB_TXN);
        } else {
            nb_feed(feed);
        }
        let tb = nb_us();
        rcw_dispatch();
        let fc = nb_minflt();
        let tc = nb_us();
        if mp_live == 0 {
            break;
        }
        num = wadd(num, 1);
        ts = wadd(ts, bms);
        hd_copy(bh, bufaddr(vt_tip), 32);
        vt_build_ms = nb_bdl;
        vt_build_maxtx = nb_maxtx;
        vpx_wm_tick();
        let dc = nb_decoy;
        if dc > 0 && num % dc == 0 {
            // a decoy first (NB_DECOY): a proposal on the same parent
            // in another view, kept verified and never finalized
            if nb_propose(bh, wadd(num, NB_DECOY_VIEW), ts, out) == 1 {
                nb_ndecoy = wadd(nb_ndecoy, 1);
            }
            hd_copy(bh, bufaddr(vt_tip), 32);
        }
        let xk = nb_extra;
        if xk > 0 && num % xk == 0 {
            nb_xfill(num);
            vt_extra = bufaddr(nb_xd);
            vt_extra_n = NB_XN;
        }
        let pr = nb_propose(bh, num, ts, out);
        vt_extra_n = 0;
        let td = nb_us();
        let fd = nb_minflt();
        let k = pr_nsel;
        let len = pr_p;
        if pr != 1 {
            bad = wadd(bad, 1);
            put('n'); put('b'); put(' '); put('f'); put('a'); put('i'); put('l');
            nb_kv('b', 'l', 'k', num);
            nb_kv('c', 'o', 'd', vt_propose_code);
            put('\n');
            flush();
            break;
        }
        if nb_chain == 1 {
            let bn = nb_blk_n;
            if bn == 0 {
                bn = len;
            }
            if bn > PR_CAP {
                px_exit(70);
                return 0;
            }
            put('B'); put(' '); put_num(num); put(' '); nb_hex(out, 32); put(' '); put('0'); put('\n');
            put('R'); put(' ');
            if nb_blk_n > 0 {
                nb_hex(nb_blkm(), bn);
            } else {
                nb_hex(pr_bufm(), bn);
            }
            put('\n');
        } else {
            if nb_chain == 2 {
                let kn = nb_blk_n;
                if kn == 0 {
                    kn = len;
                }
                if kn > PR_CAP {
                    px_exit(70);
                    return 0;
                }
                if nb_blk_n > 0 {
                    nb_keep(num, out, nb_blkm(), kn);
                } else {
                    nb_keep(num, out, pr_bufm(), kn);
                }
            }
            nb_hline(num, out);
        }
        let fe = nb_minflt();
        let te = nb_us();
        vt_node_finalized(out, 0, num, 0, 0);
        let tf = nb_us();
        let ff = nb_minflt();
        if mem_eq(bufaddr(vt_tip), out, 32) == 0 {
            bad = wadd(bad, 1);
        } else {
            built = wadd(built, 1);
        }
        let root = pr_stg[PR_G_ROOT];
        let ex = wmul(pr_ms_exec, 1000);
        if ex > root {
            ex = ex - root;
        } else {
            ex = 0;
        }
        t_admit = wadd(t_admit, wsub(tb, ta));
        t_rec = wadd(t_rec, wsub(tc, tb));
        t_prop = wadd(t_prop, wsub(td, tc));
        t_cls = wadd(t_cls, pr_stg[PR_G_CLS]);
        t_lres = wadd(t_lres, pr_stg[PR_G_LRES]);
        t_merge = wadd(t_merge, pr_stg[PR_G_MERGE]);
        t_exec = wadd(t_exec, ex);
        t_exec_f = wadd(t_exec_f, pr_us_exec);
        t_root = wadd(t_root, root);
        t_seal = wadd(t_seal, pr_stg[PR_G_SEAL]);
        t_fin = wadd(t_fin, wsub(tf, te));
        nb_ins_tot = wadd(nb_ins_tot, pr_ins_exec);
        ntx = wadd(ntx, k);
        nb_gas = wadd(nb_gas, pr_gas);
        if k > maxtx {
            maxtx = k;
        }
        if num >= 1 && num <= NB_BN {
            nb_bt[num - 1] = k;
        }
        if nb_chain != 1 {
            put('n'); put('b'); put(' ');
            nb_kv('b', 'l', 'k', num);
            nb_kv('t', 'x', 's', k);
            nb_kv('g', 'a', 's', pr_gas);
            nb_kw(0, wsub(tb, ta));
            nb_kw(1, wsub(tc, tb));
            nb_kw(2, wsub(td, tc));
            nb_kw(3, pr_stg[PR_G_CLS]);
            nb_kw(4, pr_stg[PR_G_LRES]);
            nb_kw(5, pr_stg[PR_G_MERGE]);
            nb_kw(6, ex);
            nb_kw(7, root);
            nb_kw(8, pr_stg[PR_G_SEAL]);
            nb_kw(9, wsub(tf, te));
            nb_kw(10, mp_live);
            nb_usf(0, pr_us_exec);
            nb_kw(58, wsub(fd, fc));
            nb_kw(59, wsub(ff, fe));
            nb_kv('c', 'a', 'p', pr_selcap);
            if ins == 1 {
                nb_ins_kv(pr_ins_exec);
            }
            put('\n');
            flush();
        }
    }
    // median transactions a block
    let p50 = nb_p50(num);
    let total = wadd(wadd(t_admit, t_rec), wadd(t_prop, t_fin));
    let sel = wadd(wadd(t_cls, t_lres), t_merge);
    put('R'); put('E'); put('S'); put('U'); put('L'); put('T');
    nb_kw(11, num);
    nb_kw(12, ntx);
    nb_kw(13, nb_gas);
    nb_kw(14, built);
    let ok = 0;
    if bad == 0 && built == num && num > 0 {
        ok = 1;
    }
    nb_kw(15, ok);
    nb_kw(16, total);
    nb_kw(17, nb_rate(ntx, total));
    nb_kw(18, nb_div(nb_gas, wadd(total, 1)));
    nb_kw(19, nb_rate(ntx, wadd(t_admit, t_rec)));
    nb_kw(20, nb_rate(ntx, sel));
    nb_kw(21, nb_rate(ntx, t_exec));
    nb_usf(1, nb_rate(ntx, t_exec_f));
    nb_kw(22, nb_rate(ntx, t_root));
    nb_kw(23, nb_rate(ntx, t_seal));
    nb_kw(24, nb_rate(ntx, t_fin));
    nb_kw(25, nb_sat(t_prop, wadd(wadd(sel, t_exec), wadd(t_root, t_seal))));
    nb_kw(26, p50);
    nb_kw(27, maxtx);
    nb_kw(57, vt_n_lwalk);
    nb_kw(28, vt_n_rcw_hit);
    nb_kw(29, vt_n_build_skip);
    nb_kw(30, vt_n_build_cut);
    nb_kw(31, wadd(wsub(nb_n, nb_used), mp_live));
    if ins == 1 {
        nb_ins_kv(nb_ins_tot);
        if imp_ins_fd != 0 {
            put(' '); put('e'); put('x'); put('e'); put('c'); put('_'); put('i'); put('n'); put('s'); put('_'); put('t'); put('x'); put('=');
            let dn = ntx;
            if dn == 0 {
                dn = 1;
            }
            put_num(nb_ins_tot / dn);
        }
    }
    imp_px_summary();
    xe_summary();
    if nb_decoy > 0 {
        nb_kv('d', 'c', 'y', nb_ndecoy);
    }
    nb_prop_summary();
    put('\n');
    flush();
    nb_keep_dump();
    return 0;
}
