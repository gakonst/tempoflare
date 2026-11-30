// ConfigurableAccount precompile check (node/pc_ca.tl at 0xAACC00..): reads
// a vector script on stdin and prints what the precompile did, for
// tests/node/ca/run.sh to compare with tests/node/ca/expected.txt. The node
// state is node/state_store.tl over an empty witness (if_state_hf below T14, so an account never
// written has no commitment); tl-exec loads it lazily (tp_miss) and writes
// back through tempo.tl tp_write_back. Lines:
//   # ...                                    comment, echoed
//   F <tempo fork>                           new block and tx at that fork (gas.tl Fork)
//   A <addr> <nonce> <balance32> <code|-> <commitment32|->   node account
//   T <origin> <direct|-> <eligibility>      ca_seed (0 auth list, 1 not root, 2 root)
//   W <addr>                                 warm the account
//   C <caller> <static> <gas> <calldata>     call 0xAACC: "R <success> <gas used> <output|->",
//                                            then "L <topics...> <data|->" per log it added
//   P / V                                    journal snapshot / revert to it
//   X                                        end the tx (sx_tx_end) and write back (tp_write_back)
//   E <addr>                                 exec view: "E <code|-> <commitment>"
//   N <addr>                                 node view: "N <nonce> <code|-> <commitment>"
//   K <origin>                               keychain transient tx_origin (root-key context)
//   Z <addr> <caller> <static> <gas> <calldata>  C at any Tempo precompile
//   M <addr> <slot32> <value32>              set a storage slot of addr (node state)
//   G <addr> <slot32>                        "G <value32>": the slot as the tx sees it
//   U <addr>                                 the account's code as a lazy witness that left it
//                                            out has it: its code hash only (tempo.tl tp_cmiss)

var cd_envb: [u8; BE_SIZE];
var cd_inb: [u8; 65536];   // calldata
var cd_ab: [u8; 64];       // 32-byte scratch values
var cd_bb: [u8; 64];
var cd_cb: [u8; 64];
var cd_db: [u8; 64];
var cd_hexb: [u8; 4096];
var cd_snap: u64;

// The n bytes at p (memory the node handed back: output, code, logs) in
// hex, copied out 4096 at a time (exec/state.tl sx_bytes_copy).
fn cd_hex_raw(p: u64, n: u64) -> u64 {
    let b = bufaddr(cd_hexb);
    let k = 0;
    while k < 65536 fuel 65536 {
        let o = k * 4096;
        if o >= n {
            return 0;
        }
        let m = n - o;
        if m > 4096 {
            m = 4096;
        }
        sx_bytes_copy(b, wadd(p, o), m);
        put_hex(b, m);
        k = k + 1;
    }
    return 0;
}

fn cd_hex_or_dash(p: u64, n: u64) -> u64 {
    if n == 0 {
        put(45);
        return 0;
    }
    return cd_hex_raw(p, n);
}

// After spaces: 1 (and past it) if the next character is "-".
fn cd_dash() -> u64 {
    skip_sp();
    let p = ip;
    if p < in_len && p < IN_CAP && inb[p] == 45 {
        ip = p + 1;
        return 1;
    }
    return 0;
}

// A 20-byte address token into dst ("-" for none: returns 0).
@span(dst, 64) fn cd_addr(dst: u64) -> u64 {
    if cd_dash() {
        return 0;
    }
    get_hex(dst, 64);
    return dst;
}

fn cd_line_echo() -> u64 {
    let n = in_len;
    if n > IN_CAP {
        exit(5);
    }
    let p = ip;
    while p < n && inb[p] != 10 fuel IN_CAP {
        put(inb[p]);
        p = p + 1;
    }
    ip = p;
    put(10);
    return 0;
}

fn cd_acct() -> u64 {
    let a = bufaddr(cd_ab);
    let b = bufaddr(cd_bb);
    let c = bufaddr(cd_cb);
    let d = bufaddr(cd_db);
    get_hex(a, 64);
    let nonce = get_dec();
    get_hex(b, 64);
    let code = bufaddr(cd_inb);
    let clen = 0;
    if cd_dash() == 0 {
        clen = get_hex(code, 65536);
    }
    keccak256(code, clen, c);
    tp_if_set_account(a, nonce, b, c);
    tp_if_set_code(a, code, clen);
    if cd_dash() == 0 {
        get_hex(d, 64);
        tp_if_set_cc(a, d);
    }
    return 0;
}

fn cd_call() -> u64 {
    return cd_call_at(ca_a);
}

// Z <addr> <caller> <static> <gas> <calldata>: cd_call at any precompile.
fn cd_call_any() -> u64 {
    let d = bufaddr(cd_db);
    get_hex(d, 64);
    return cd_call_at(d);
}

// "L <topics...> <data|->" for each log from l0 on.
fn cd_logs(l0: u64) -> u64 {
    let nl = lg_count();
    let j = 0;
    while j < 64 fuel 64 {
        let k = wadd(l0, j);
        if k >= nl || k > LG_MAX {
            return 0;
        }
        put(76);
        let nt = lg_ntop(k);
        let t = 0;
        while t < 4 fuel 4 {
            if t >= nt {
                break;
            }
            put(32);
            put_hex(lg_topic(k, t), 32);
            t = t + 1;
        }
        put(32);
        cd_hex_or_dash(lg_data(k), lg_dlen(k));
        put(10);
        j = j + 1;
    }
    return 0;
}

fn cd_call_at(target: u64) -> u64 {
    let caller = bufaddr(cd_ab);
    let inp = bufaddr(cd_inb);
    get_hex(caller, 64);
    let stat = get_dec();
    let gas = get_dec();
    let n = get_hex(inp, 65536);
    let l0 = lg_count();
    ev_pc_static = stat;
    let r = tp_if_precompile_call(target, caller, bufaddr(cd_bb), inp, n, gas, bufaddr(cd_envb));
    ev_pc_static = 0;
    if r != IfRes.Ok {
        put(82); put(32); put(85); put(32); put_num(np_uns_why); put(10);
        return 0;
    }
    if if_pc_success != 1 {
        // a reverted or halted call drops its journal entries (tp_precompile)
        jr_revert(cd_snap);
        lg_sync();
    }
    put(82); put(32); put_num(if_pc_success); put(32); put_num(if_pc_gas); put(32);
    cd_hex_or_dash(if_pc_out, if_pc_out_len);
    put(10);
    lg_sync();
    return cd_logs(l0);
}

fn cd_exec_view() -> u64 {
    let a = bufaddr(cd_ab);
    let w = bufaddr(cd_bb);
    get_hex(a, 64);
    w_from_be(w, a, 0, 20);
    let i = sx_slot(w);
    if i >= SX_MAXA {
        exit(6);
    }
    put(69); put(32);
    cd_hex_or_dash(acct_code(i), acct_code_len(i));
    put(32);
    put_hex(tp_cc_ptr(i), 32);
    put(10);
    return 0;
}

fn cd_node_view() -> u64 {
    let a = bufaddr(cd_ab);
    let c = bufaddr(cd_cb);
    let d = bufaddr(cd_db);
    get_hex(a, 64);
    tp_if_account(a, bufaddr(cd_bb), c);
    let nonce = if_nonce;
    tp_if_code(c);
    let st = tp_if_cc(a, d);
    put(78); put(32); put_num(nonce); put(32);
    cd_hex_or_dash(if_code, if_code_len);
    put(32);
    if st != IfRes.Ok {
        put(63);
    } else {
        put_hex(d, 32);
    }
    put(10);
    return 0;
}

@total fn cd_fork(t: u64) -> u64 {
    gas_set_fork(FORK_OSAKA, Fork(t));
    tx_set_tempo(Fork(t));
    if_state_hf = 0;
    tp_miss = 0;
    sx_reset();
    tp_miss = 1;
    lg_reset();
    sx_tx_begin();
    cd_snap = 0;
    return 0;
}


// ---- configurable-account transaction signatures ----------------------------
//   H <tx>                 the tx's signing hash: "H <hash>" (tx: the RLP string
//                          wrapping 0x76 || payload, as a block body carries it)
//   Q <tx> <paid>          sender recovery (the owner quorum, sighash.tl
//                          ca_verify): "Q <status> <sender>"; for a valid bare
//                          configurable signature then "G <verification gas>
//                          <role gas|invalid> <registers>" (pc_ca.tl ca_sig_vgas,
//                          ca_role_gas with creation_paid = paid) and, when it
//                          registers, the registration's logs (L lines)
fn cd_dec_tx() -> u64 {
    let inp = bufaddr(cd_inb);
    let n = get_hex(inp, 65536);
    if n > 65536 {
        exit(5);
    }
    if pn == 0 {
        pn = 1;                      // slot 0 stands for none
    }
    let t = pool_alloc(1);
    if dec_field(DEC_DEP, FieldKind.Tx, 0, t, inp, n) != 0 {
        return 0;
    }
    return t;
}

@grant(decode) fn cd_sighash() -> u64 {
    let t = cd_dec_tx();
    let c = bufaddr(cd_cb);
    put(72); put(32);
    if t == 0 || tx_sighash(t, c) != 0 {
        put(63); put(10);
        return 0;
    }
    put_hex(c, 32);
    put(10);
    return 0;
}

fn cd_recover() -> u64 {
    let t = cd_dec_tx();
    let paid = get_dec();
    let b = bufaddr(cd_bb);
    let d = bufaddr(cd_db);
    put(81); put(32);
    if t == 0 {
        put(63); put(10);
        return 0;
    }
    hd_zero(d, 32);
    let e = recover_sender(t, d);
    put_num(e); put(32); put_hex(d, 20); put(10);
    if e != 0 {
        return 0;
    }
    let f = fld(pool_v(t), T_SIG);
    let fl = pool_l(f);
    if sig_parse(DEC_DEP, pool_span(f, fl), fl, SigMode.Tempo) != 0 || sg_prim != SigType.Config || sg_user != 0 {
        return 0;
    }
    let c = sg_ca;
    let vg = ca_sig_vgas(c);
    w_from_be(b, d, 0, 20);
    let si = sx_slot(b);
    hd_zero(b, 64);
    let g = ca_role_gas(c, si, paid);
    put(71); put(32); put_num(vg); put(32);
    if g == TP_MAX {
        put(45);
    } else {
        put_num(g);
    }
    put(32); put_num(ca_reg); put(10);
    if g != TP_MAX && ca_reg == 1 {
        let l0 = lg_count();
        ca_register(c, si);
        lg_sync();
        cd_logs(l0);
    }
    return 0;
}


//   J <tx>                         the whole transaction through the handler (exec_tx)
//                                  in a block of its own at the F fork (base fee 0,
//                                  gas limit 30M): "T <status> <gas used|-> <sender>"
//                                  (status: 0 ok, else the IF_* code and, unavailable,
//                                  "U <reason>"; "I <code>" for hd_inv's last code), then
//                                  "S <success> <its receipt logs, RLP>"
fn cd_tx() -> u64 {
    let t = cd_dec_tx();
    let d = bufaddr(cd_db);
    let env = bufaddr(cd_envb);
    put(84); put(32);
    if t == 0 {
        put(63); put(10);
        return 0;
    }
    hd_init();
    hd_zero(d, 32);
    let e = recover_sender(t, d);
    if e != 0 {
        put(81); put(32); put_num(e); put(10);
        return 0;
    }
    store64(env + BE_NUMBER, 1);
    store64(env + BE_GAS_LIMIT, 30000000);
    store64(env + BE_BASE_FEE, 0);
    store64(env + BE_HARDFORK, gas_tempo);
    exec_block_begin(env);
    hd_inv_last = 0;
    if_txquiet = 1;
    let r = exec_tx(t, d, env);
    put_num(r); put(32);
    if r == IfRes.Ok {
        put_num(if_gas_used);
    } else {
        put(45);
    }
    put(32); put_hex(d, 20);
    if r == IfRes.Unavailable {
        put(32); put(85); put(32); put_num(hd_aa_unsup);
    }
    if r == IfRes.Invalid {
        put(32); put(73); put(32); put_num(hd_inv_last);
    }
    put(10);
    if r != IfRes.Ok {
        return 0;
    }
    put(83); put(32); put_num(if_success); put(32);
    cd_hex_raw(if_logs, if_logs_len);
    put(10);
    return 0;
}

//   S <account> <gas> <calldata|->  the [0xef] account shim in account's frame: an R line
//   Y <addr> <gas> <calldata>      any Tempo precompile, caller 0x80..08: an R line
fn cd_r_line(r: u64) -> u64 {
    if r != IfRes.Ok {
        put(82); put(32); put(85); put(32); put_num(np_uns_why); put(10);
        return 0;
    }
    put(82); put(32); put_num(if_pc_success); put(32); put_num(if_pc_gas); put(32);
    cd_hex_or_dash(if_pc_out, if_pc_out_len);
    put(10);
    return 0;
}

fn cd_shim() -> u64 {
    let a = bufaddr(cd_ab);
    let inp = bufaddr(cd_inb);
    get_hex(a, 64);
    let gas = get_dec();
    let n = 0;
    if cd_dash() == 0 {
        n = get_hex(inp, 65536);
    }
    return cd_r_line(tp_if_account_call(a, inp, n, gas, bufaddr(cd_envb)));
}

fn cd_any() -> u64 {
    let a = bufaddr(cd_ab);
    let b = bufaddr(cd_bb);
    let c = bufaddr(cd_cb);
    let inp = bufaddr(cd_inb);
    get_hex(a, 64);
    let gas = get_dec();
    let n = get_hex(inp, 65536);
    hd_zero(c, 32);
    store8(c, 0x80);
    store8(c + 19, 8);
    hd_zero(b, 64);
    return cd_r_line(tp_if_precompile_call(a, c, b, inp, n, gas, bufaddr(cd_envb)));
}

@grant(rawstate) fn main() -> u64 {
    hash_use_jit();
    tempo_schemas();
    na_init();
    np_init();
    ca_init();
    let env = bufaddr(cd_envb);
    let a = bufaddr(cd_ab);
    let b = bufaddr(cd_bb);
    let c4 = bufaddr(cd_cb);
    let d = bufaddr(cd_db);
    store64(env + BE_TIMESTAMP, 1800000000);
    store64(env + BE_CHAIN_ID, 4217);
    read_in();
    let it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        let c = get_tag();
        if c == 0 {
            break;
        }
        if c == 35 {
            put(35);
            cd_line_echo();
        } else if c == 70 {
            cd_fork(get_dec());
        } else if c == 65 {
            cd_acct();
        } else if c == 84 {
            let o = cd_addr(a);
            let dd = cd_addr(c4);
            ca_seed(o, dd, CaElig(get_dec()));
        } else if c == 87 {
            get_hex(a, 64);
            w_from_be(b, a, 0, 20);
            let wi = sx_slot(b);
            if wi >= SX_MAXA {
                exit(6);
            }
            sx_warm_acct(wi);
            hd_zero(b, 64);
        } else if c == 67 {
            cd_snap = jr_n;
            cd_call();
            hd_zero(b, 64);
        } else if c == 80 {
            cd_snap = jr_n;
        } else if c == 86 {
            jr_revert(cd_snap);
            lg_sync();
        } else if c == 88 {
            lg_sync();
            sx_tx_end();
            let r = tp_write_back();
            put(88); put(32); put_num(r); put(10);
            sx_tx_begin();
        } else if c == 69 {
            cd_exec_view();
        } else if c == 78 {
            cd_node_view();
        } else if c == 72 {
            cd_sighash();
        } else if c == 81 {
            cd_recover();
        } else if c == 83 {
            cd_shim();
        } else if c == 89 {
            cd_any();
        } else if c == 90 {
            cd_snap = jr_n;
            cd_call_any();
            hd_zero(b, 64);
        } else if c == 74 {
            cd_tx();
        } else if c == 77 {
            get_hex(a, 64);
            get_hex(c4, 64);
            get_hex(d, 64);
            tp_if_sstore(a, c4, d);
        } else if c == 71 {
            get_hex(a, 64);
            get_hex(c4, 64);
            let ge = hd_ent(a, c4);
            if ge >= SX_MAXS {
                exit(6);
            }
            w_to_be(d, 0, wadd(sx_ent(ge), 40));
            put(71); put(32); put_hex(d, 32); put(10);
        } else if c == 85 {
            // U <addr>: as tempo.tl tp_miss_acct leaves an account whose
            // code the iface could not give (tp_load_failed): no code, its
            // hash in tp_cmiss_h
            get_hex(a, 64);
            w_from_be(b, a, 0, 20);
            let ui = sx_slot(b);
            if ui >= SX_MAXA {
                exit(6);
            }
            keccak256(acct_code(ui), acct_code_len(ui), tp_cmiss_at(ui));
            tp_cmiss[ui] = 1;
            sx_code[ui] = 0;
            sx_clen[ui] = 0;
            hd_zero(b, 64);
        } else if c == 75 {
            // K <origin>: the keychain's transient tx_origin (slot 5;
            // transaction_key, slot 4, stays zero: the root key)
            get_hex(a, 64);
            w_from_be(b, np_a_kc, 0, 20);
            let ki = sx_slot(b);
            w_set64(c4, 5);
            w_from_be(d, a, 0, 20);
            let te = sx_sfind(1, ki, c4, 1);
            if te == 0 || te > SX_MAXT {
                exit(6);
            }
            sx_t_write(te - 1, d);
            hd_zero(b, 64);
        } else {
            put(63); put(10);
            skip_line();
        }
    }
    flush();
    return 0;
}
