// Validator JSON-RPC driver (node lane): node/voter.tl's hooks and
// node/propose.tl's builder with the follower's JSON-RPC (node/rpc*.tl)
// joined by node/val_rpc.tl, as drivers/sx_validator.tl links them
// (scripts/node-devnet/build-validator.sh), over a follower input: node/fetch.sh
// lines (genesis alloc as A/S, then B/R blocks) with "J <request>" lines
// between blocks (tests/node/rpc_pool's fixtures). Each answer is printed
// as "rpc <json>", as drivers/node_follow.tl prints it. The genesis block
// anchors the node; then for each later block of the input:
//   vt_node_propose builds on the tip from the mempool, which holds only what
//   eth_sendRawTransaction admitted and node/rpc_pool.tl found pending
//   (pl_sink_add), with the block's timestamp, beneficiary and extra data;
//   the proposal is compared with the input's block: its transactions (the
//   same hashes in the same order: what the Rust node's pool picked) and
//   the roots and gas its execution gave (receipts root, logs bloom, gas
//   used, transactions root, and the state root);
//   mode s (argument 1 absent or "s"): the input's block is then verified
//     and committed, so the chain and every later answer stay the Rust
//     node's;
//   mode o: our proposal is committed instead (the chain is the tl
//     builder's own), and printed as "O B <number> <hash> <txs>" and
//     "O R <block>" lines a follower can import.
// "P <ms>" (not a fetch.sh line) proposes on the tip at timestamp ms and
// commits the proposal in both modes (a chain that mined nothing: the
// block the tl validator builds from what its pool holds), printing its
// transactions as "ptx <hash>". "X <hex>" sets the extra data of the next
// "P" proposal (a DKG outcome at an epoch's last block, which tempo's
// CurrentCommittee call reads from T8); a proposal without one has none.
// Each commit moves the RPC's head (node/voter.tl vt_committed). Prints
// "prop <number> txs=<input's> sel=<ours> same=<0|1> rcpt=<0|1> sr=<0|1>"
// per proposal (rcpt: the same transactions root, receipts root, logs
// bloom and gas used; sr: the same state root, which on our own chain
// differs from the block after the first, the parent hash being in state
// by EIP-2935) and one summary line.

var wv: [u8; 512] = "valrpc blocks proposed propose_ok same_txs same_receipts same_state txs_input txs_built committed commit_fail rpc_sink rpc_del rpc_blocks mp_in mp_dup mp_inc mp_bad mp_seen mp_strike own_blocks extra_proposals rx_kept rx_again hx_keep hx_hit ";

var mode: u64;
var pout: [u8; 64];
var xb: u64;                // extra data (65536)
const BT_N = 4096;
const BT_B = 131072;        // BT_N * 32
var bt: [u8; BT_B];         // the input block's tx hashes
var rr: [u8; 512];          // 32 x 5: the input block's state, tx, receipts roots, bloom (256)
var pa: [u8; 64];
var pb: [u8; 64];
var anchored: u64;
var n_blocks: u64;
var n_prop: u64;
var n_pok: u64;
var n_same: u64;
var n_roots: u64;
var n_sroot: u64;
var n_txin: u64;
var n_txbuilt: u64;
var n_commit: u64;
var n_cfail: u64;
var n_own: u64;
var n_extra: u64;
var last_ms: u64;
var vq_bhb: [u8; 64];       // the 64 bytes bh points at
var vq_tmpb: [u8; 64];      // the 64 bytes tmp points at
var vq_fb: [u8; 256];       // a decoded field's bytes
var vq_z20: [u8; 32];       // zeros


fn wvw(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 511 fuel 512 {
        if wv[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 512 && wv[i] != ' ' fuel 512 {
        put(wv[i]);
        i = i + 1;
    }
    return 0;
}

fn kv(k: u64, v: u64) -> u64 {
    put(' ');
    wvw(k);
    put('=');
    put_num(v);
    return 0;
}

@span(a, n) @pre(n <= 268435456) fn put0x(a: u64, n: u64) -> u64 {
    put('0');
    put('x');
    put_hex(a, n);
    return 0;
}

// The pool after block num finalized: "mp <num> live= seen= inc= lx="
// (lx: the xor of its live entries' hash keys), which tests/node/val_rpc
// compares with TL_FIN_HX on and off (node/pr_hx.tl).
fn mp_state(num: u64) -> u64 {
    let x = 0;
    let s = 0;
    while s < MP_N fuel MP_N {
        if mp_st[s] != MpState.Free {
            x = x ^ load64(mp_hash_of(s));
        }
        s = s + 1;
    }
    put('m'); put('p'); put(' ');
    put_num(num);
    put(' '); put('l'); put('i'); put('v'); put('e'); put('=');
    put_num(mp_live);
    put(' '); put('s'); put('e'); put('e'); put('n'); put('=');
    put_num(mp_n_seen);
    put(' '); put('i'); put('n'); put('c'); put('=');
    put_num(mp_inc_n);
    put(' '); put('l'); put('x'); put('=');
    put_num(x);
    put(10);
    return 0;
}

// 1 when the n bytes at a equal decoded field f's first n bytes (as
// mem_eq(a, po[f], n)).
@span(a, n) @pre(n <= 256) fn vq_eqf(a: u64, f: u64, n: u64) -> u64 {
    mem_copy(bufaddr(vq_fb), pool_o(f), n);
    return mem_eq(a, bufaddr(vq_fb), n);
}

// Commits the kept block with digest d (verified first). 1 when it is the tip.
@span(d, 32) fn commit(d: u64, num: u64) -> u64 {
    if vt_node_verify(bufaddr(vt_tip), d) != 1 {
        n_cfail = wadd(n_cfail, 1);
        return 0;
    }
    vt_node_finalized(d, 0, num, 0, 0);
    mp_state(num);
    if mem_eq(bufaddr(vt_tip), d, 32) == 0 {
        n_cfail = wadd(n_cfail, 1);
        return 0;
    }
    n_commit = wadd(n_commit, 1);
    return 1;
}

// Our proposal on the tip at ms with the beneficiary and extra data set.
// Writes its digest to pout; 1 built.
fn propose(num: u64, ms: u64) -> u64 {
    n_prop = wadd(n_prop, 1);
    vt_ctx_epoch = 0;
    vt_ctx_pview = 0;
    hd_zero(bufaddr(vt_ctx_leader), 32);
    let r = vt_node_propose(bufaddr(vt_tip), num, ms, bufaddr(pout));
    vt_extra_n = 0;
    if r == 1 {
        n_pok = wadd(n_pok, 1);
        n_txbuilt = wadd(n_txbuilt, pr_nsel);
    }
    return r;
}

// The tip (just committed) as follower input lines.
@span(d, 32) fn emit_own(d: u64, num: u64) -> u64 {
    put('O'); put(' '); put('B'); put(' ');
    put_num(num);
    put(' ');
    put0x(d, 32);
    put(' ');
    put_num(pr_nsel);
    put(10);
    put('O'); put(' '); put('R'); put(' ');
    let tn = vt_tip_len;
    let tb = vt_bytes(vt_tip_raw, tn);
    if tn <= 268435456 {
        put0x(tb, tn);
    } else {
        // past RAW_CAP: no block is this long
        px_exit(70);
        return 0;
    }
    put(10);
    n_own = wadd(n_own, 1);
    return 0;
}

// The block's len bytes are at raw, which is rb (RAW_CAP bytes).
@grant(decode) @span(rb, RAW_CAP) fn do_block(num: u64, len: u64, rb: u64) -> u64 {
    n_blocks = wadd(n_blocks, 1);
    if anchored == 0 {
        if vt_anchor(raw, len) == 0 {
            anchored = 1;
            if len > RAW_CAP {
                // get_hex stores at most its cap
                px_exit(70);
                return 0;
            }
            vr_anchor(rb, len);
            if vt_decode(raw, len) == 0 {
                last_ms = imp_ms(fld(0, 0));
            }
        }
        return 0;
    }
    if vt_decode(raw, len) != 0 {
        n_cfail = wadd(n_cfail, 1);
        return 0;
    }
    // the input block: its transactions, roots, gas, timestamp, beneficiary, extra
    let hdr = fld(0, 0);
    let inner = imp_inner(hdr);
    let ms = imp_ms(hdr);
    last_ms = ms;
    mem_copy(vt_fee_recipient, pool_o(fld(inner, I_BENEFICIARY)), 20);
    let xf = fld(inner, I_EXTRA);
    vt_extra_n = pool_l(xf);
    mem_copy(xb, pool_o(xf), pool_l(xf));
    vt_extra = xb;
    let q = bufaddr(rr);
    mem_copy(q, pool_o(fld(inner, I_STATE_ROOT)), 32);
    mem_copy(q + 32, pool_o(fld(inner, I_TX_ROOT)), 32);
    mem_copy(q + 64, pool_o(fld(inner, I_RECEIPTS_ROOT)), 32);
    mem_copy(q + 96, pool_o(fld(inner, I_BLOOM)), 256);
    let gas = imp_u(hdr, I_GAS_USED);
    let txs = fld(0, B_TXS);
    let ntx = pool_l(txs);
    let tx0 = pool_v(txs);
    n_txin = wadd(n_txin, ntx);
    let k = 0;
    while k < ntx && k < BT_N fuel BT_N {
        enc_init();
        enc_tx_2718(wadd(tx0, k));
        keccak256(wb, wp, bufaddr(bt) + k * 32);
        k = k + 1;
    }
    let pr = propose(num, ms);
    let same = 0;
    let roots = 0;
    let sroot = 0;
    if pr == 1 {
        same = pr_nsel == ntx && ntx <= BT_N;
        let i = 0;
        while same && i < ntx && i < BT_N fuel BT_N {
            if mem_eq(mp_hash_of(pr_sel[i]), bufaddr(bt) + i * 32, 32) == 0 {
                same = 0;
            }
            i = i + 1;
        }
        let s = vt_find(bufaddr(pout));
        if s != VT_NONE && s >= VT_N {
            // vt_raw[s] trapped
            px_exit(70);
            return 0;
        }
        if s < VT_N && vt_decode(vt_raw[s], vt_len[s]) == 0 {
            let h2 = fld(0, 0);
            let in2 = imp_inner(h2);
            roots = vq_eqf(q + 32, fld(in2, I_TX_ROOT), 32) == 1 && vq_eqf(q + 64, fld(in2, I_RECEIPTS_ROOT), 32) == 1 && vq_eqf(q + 96, fld(in2, I_BLOOM), 256) == 1 && imp_u(h2, I_GAS_USED) == gas;
            sroot = vq_eqf(q, fld(in2, I_STATE_ROOT), 32);
        }
    }
    if same {
        n_same = wadd(n_same, 1);
    }
    if roots {
        n_roots = wadd(n_roots, 1);
    }
    if sroot == 1 {
        n_sroot = wadd(n_sroot, 1);
    }
    put('p'); put('r'); put('o'); put('p'); put(' ');
    put_num(num);
    put(' '); put('t'); put('x'); put('s'); put('=');
    put_num(ntx);
    put(' '); put('s'); put('e'); put('l'); put('=');
    put_num(wmul(pr_nsel, pr));
    put(' '); put('s'); put('a'); put('m'); put('e'); put('=');
    put_num(same);
    put(' '); put('r'); put('c'); put('p'); put('t'); put('=');
    put_num(roots);
    put(' '); put('s'); put('r'); put('=');
    put_num(sroot);
    if pr != 1 {
        put(' '); put('c'); put('o'); put('d'); put('e'); put('=');
        put_num(vt_propose_code);
    }
    put(10);
    if mode == 1 && pr == 1 {
        if commit(bufaddr(pout), num) == 1 {
            emit_own(bufaddr(pout), num);
        }
        return 0;
    }
    vt_node_block(bufaddr(vq_bhb), raw, len);
    commit(bufaddr(vq_bhb), num);
    return 0;
}

// "P <ms>": a block on the tip from what the pool holds, committed.
fn do_extra(ms: u64) -> u64 {
    n_extra = wadd(n_extra, 1);
    // ends the genesis load when no block followed it (st_load_done)
    prestate_reset();
    let num = wadd(vt_tip_num, 1);
    mem_copy(vt_fee_recipient, bufaddr(vq_z20), 20);
    let m = ms;
    if m <= last_ms {
        m = wadd(last_ms, 1000);
    }
    last_ms = m;
    if propose(num, m) != 1 {
        put('p'); put('r'); put('o'); put('p'); put(' ');
        put_num(num);
        put(' '); put('f'); put('a'); put('i'); put('l'); put(' ');
        put_num(vt_propose_code);
        put(10);
        return 0;
    }
    let i = 0;
    while i < pr_nsel && i < PR_MAXTX fuel PR_MAXTX {
        put('p'); put('t'); put('x'); put(' ');
        put0x(mp_hash_of(pr_sel[i]), 32);
        put(10);
        i = i + 1;
    }
    if i < pr_nsel {
        // the old loop's fuel (PR_MAXTX) ran out
        px_exit(70);
        return 0;
    }
    let n = pr_nsel;
    if commit(bufaddr(pout), num) == 1 {
        emit_own(bufaddr(pout), num);
    }
    put('p'); put('r'); put('o'); put('p'); put(' ');
    put_num(num);
    put(' '); put('s'); put('e'); put('l'); put('=');
    put_num(n);
    put(10);
    return 0;
}

// No peers to gossip to (node/val_rpc.tl).
fn node_gossip_tx(p: u64, n: u64) -> u64 {
    return 0;
}

fn dw_announce(p: u64, n: u64, h32: u64) -> u64 {
    return 0;
}

fn main() -> u64 {
    tempo_schemas();
    let rawb = rt_alloc(RAW_CAP);
    raw = rawb;
    bh = bufaddr(vq_bhb);
    let xbl = rt_alloc(65536);
    xb = xbl;
    tmp = bufaddr(vq_tmpb);
    let pcb = rt_alloc(1048576);
    if argc() > 1 {
        na_arg(1);
        if na_a[0] == 'o' {
            mode = 1;
        }
    }
    if_txquiet = 1;
    pr_init();
    // the RPC store and pool (no listener: J lines only), the pool's sink on
    if vr_listen(0) != 0 {
        px_exit(42);
    }
    vr_on = 1;
    read_in();
    let chain = 4217;
    let inited = 0;
    let num = 0;
    let it = 0;
    let done = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            done = 1;
            break;
        }
        if tag == 'V' {
            if imp_v_line() != 0 {
                px_exit(41);
            }
        } else if tag == 'C' {
            chain = get_dec();
        } else if tag == 'E' {
            let el = get_dec();
            imp_epoch_len = el;
            if_epoch_len = el;
        } else if tag == 'B' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                vt_init();
                inited = 1;
            }
            num = get_dec();
            get_hex(bufaddr(vq_bhb), 64);
            get_dec();
            prestate_reset();
        } else if tag == 'A' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            let pnonce = get_dec();
            let cl = get_hex(pcb, 1048576);
            if cl > 1048576 {
                // get_hex stores at most its cap
                px_exit(70);
                return 0;
            }
            prestate_account(bufaddr(pa), bufaddr(pb), pnonce, pcb, cl);
        } else if tag == 'S' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            get_hex(pcb, 1048576);
            prestate_slot(bufaddr(pa), bufaddr(pb), pcb);
        } else if tag == 'R' {
            let n = get_hex(rawb, RAW_CAP);
            do_block(num, n, rawb);
            flush();
        } else if tag == 'J' {
            rpc_line();
        } else if tag == 'X' {
            vt_extra_n = get_hex(xbl, 65536);
            vt_extra = xbl;
        } else if tag == 'P' {
            do_extra(get_dec());
            flush();
        } else {
            skip_line();
        }
    }
    if done == 0 {
        // the old loop's fuel (100000000 lines) ran out
        px_exit(70);
        return 0;
    }
    wvw(0);
    kv(1, n_blocks);
    kv(2, n_prop);
    kv(3, n_pok);
    kv(4, n_same);
    kv(5, n_roots);
    kv(6, n_sroot);
    kv(7, n_txin);
    kv(8, n_txbuilt);
    kv(9, n_commit);
    kv(10, n_cfail);
    kv(11, vr_n_sink);
    kv(12, vr_n_del);
    kv(13, vr_n_blk);
    kv(14, mp_n_in);
    kv(15, mp_n_dup);
    kv(16, mp_n_inc);
    kv(17, mp_n_bad);
    kv(18, mp_n_seen);
    kv(19, mp_n_strike);
    kv(20, n_own);
    kv(21, n_extra);
    kv(22, vt_n_rxhit);
    kv(23, vt_n_rx);
    kv(24, vt_n_hxkeep);
    kv(25, mp_n_hxhit);
    put(10);
    flush();
    return 0;
}
