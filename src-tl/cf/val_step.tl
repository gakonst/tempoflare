// The Validator DO's core (tf_init, tf_step): drivers/sx_validator.tl's
// voting Simplex validator (consensus/simplex.tl, its BLS votes, the
// certificates it assembles and checks, epochs and the DKG) as a step
// machine over the host's connections (src-tl/cf/peers_cf.tl) in place of
// its main loop's sockets. Build after drivers/sx_validator.tl (whose main
// a wasm-tf module never runs) and src-tl/cf/peers_cf.tl.
//
// tf_init's config (key=value lines):
//   sk=<64 hex>          the member's ed25519 secret (its network key)
//   share=<0x + 66 hex>  its BLS share as a signing.share file holds it
//                        (index byte, scalar), or "-" for none
//   extra=<hex>          the genesis extraData (epoch 0's DKG outcome:
//                        polynomial and players)
//   epoch_len=<n>        the genesis epochLength
//   gen=<64 hex>         block 0's hash (epoch 0's boundary digest)
//   tmo=<ms>             the view timeout (default 2000)
//   tick_ms=<ms>         the alarm's period (default 50: the loop's)
// Each step runs the event (CONN_OPEN, CONN_DATA, CONN_CLOSE: peers_cf.tl;
// TICK: nothing more) and then the validator's loop turns until no whole
// message is left (at most TFV_TURNS), and arms the next alarm tick_ms on.
// An RPC "tfv_status" answers the counters as JSON.
//
// Nothing is journaled yet: an evicted isolate restarts the validator from
// genesis with no memory of its votes (sx_validator without JOURNAL).

@kinds("the host ABI's event kinds, compared as the numbers tf_step gets");

const TFV_TURNS = 512;

var tfv_s_sk: [u8; 2] = "sk";
var tfv_s_share: [u8; 5] = "share";
var tfv_s_extra: [u8; 5] = "extra";
var tfv_s_el: [u8; 9] = "epoch_len";
var tfv_s_gen: [u8; 3] = "gen";
var tfv_s_tmo: [u8; 3] = "tmo";
var tfv_s_tick: [u8; 7] = "tick_ms";
var tfv_s_status: [u8; 10] = "tfv_status";
var tfv_hx: [u8; 65536];
var tfv_ready: u64;
var tfv_start: u64;
var tfv_last_stat: u64;
var tfv_last_tick: u64;
var tfv_burst: u64;
var tfv_ihot: u64;
var tfv_tmo: u64;
var tfv_tick: u64;
var tfv_turns: u64;
var tfv_steps: u64;
var tfv_maxturns: u64;
var tfv_hs: u64;

// The config value of key k (kn bytes) decoded from hex (an optional 0x
// first) into dst's dn bytes: its length, U64_ALL when absent or bad.
@span(k, kn, dst, dn) @pre(dn <= 1048576) fn tfv_cfg_hex(len: u64, k: u64, kn: u64, dst: u64, dn: u64) -> u64 {
    let v = tf_cfg_find(len, k, kn);
    if v == TF_NONE {
        return U64_ALL;
    }
    let e = tf_cfg_end(v, len);
    if e <= v {
        return U64_ALL;
    }
    if e - v >= 2 && tf_in8(v) == '0' && tf_in8(v + 1) == 'x' {
        v = wadd(v, 2);
    }
    let n = wsub(e, v);
    if n > 65536 {
        return U64_ALL;
    }
    let i = 0;
    while i < n fuel 65536 {
        tfv_hx[i] = tf_in8(wadd(v, i));
        i = i + 1;
    }
    return na_unhex(bufaddr(tfv_hx), n, dst, dn);
}

fn tfs_init(p: u64, n: u64) -> u64 {
    if n > TF_IN_CAP {
        tf_halt(3);
        return 1;
    }
    tf_out_reset();
    imp_bufs();
    enc_init();
    pl_maps();
    pl_envsave_buf();
    pla_ring_once();
    rpc_err_init();
    rjc_init();
    sh_init();
    if_bh_init();
    hd_init();
    vg_bd_dig_once();
    pr_init();
    let sk = bufaddr(vd_skb);
    if tfv_cfg_hex(n, bufaddr(tfv_s_sk), 2, sk, 32) != 32 {
        vd_die(1);
        return 1;
    }
    vd_sk = sk;
    let gen = bufaddr(vd_gen);
    if tfv_cfg_hex(n, bufaddr(tfv_s_gen), 3, gen, 32) != 32 {
        vd_die(1);
        return 1;
    }
    tfv_tmo = tf_cfg_num(n, bufaddr(tfv_s_tmo), 3, 2000);
    vd_tmo = tfv_tmo;
    tfv_tick = tf_cfg_num(n, bufaddr(tfv_s_tick), 7, 50);
    if tfv_tick < 1 || tfv_tick > 10000 {
        tfv_tick = 50;
    }
    vd_fetch = 300;
    vd_drop1k = 5;
    vd_alone_ms = 20000;
    // genesis: epoch 0's outcome (polynomial and players)
    let un = tfv_cfg_hex(n, bufaddr(tfv_s_extra), 5, bufaddr(vd_cur), VD_OCAP);
    if un == U64_ALL || un > VD_OCAP {
        vd_die(3);
        return 1;
    }
    vd_curn = un;
    if ep_outcome(bufaddr(vd_cur), vd_curn) != 1 || ep_o_epoch != 0 || ep_o_nplayers > NP_MAX {
        vd_die(3);
        return 1;
    }
    let np0 = ep_o_nplayers;
    if np0 <= NP_MAX {
        vd_npeer = np0;
    }
    let opn = ep_o_playersn;
    let knb = 32 * vd_npeer;
    ep_cpy(mem_sl(bufaddr(vd_keys), 512, 0, knb), mem_sl(ep_oplayersw(opn), opn, 1, knb), knb);
    ep_len = tf_cfg_num(n, bufaddr(tfv_s_el), 9, 0);
    // our key and index among the genesis players
    let c0 = mem_alloc8(NS_BYTES);
    nc_init(c0, 0, 0, sk);
    ep_cpy(bufaddr(vd_mypk), mem_sl(c0, NS_BYTES, NS_PK, 32), 32);
    let gme = U64_ALL;
    let i = 0;
    while i < vd_npeer fuel 16 {
        if ns_eq(vd_key(i), bufaddr(vd_mypk), 32) == 1 {
            gme = i;
        }
        i = i + 1;
    }
    let hs = 0;
    let sh = bufaddr(vd_shb);
    let raw = bufaddr(vd_raw);
    let shn = tfv_cfg_hex(n, bufaddr(tfv_s_share), 5, raw, 40);
    if shn == 33 {
        if gme == U64_ALL || load8(raw) != gme {
            vd_die(6);
            return 1;
        }
        hs = 1;
    }
    tfv_hs = hs;
    let nsb = bufaddr(vd_ns);
    cwv_init(nsb, 5);
    na_eputs(bufaddr(vd_m_me), 32);
    na_enum(gme);
    na_eputs(bufaddr(vd_m_of), 8);
    na_enum(vd_npeer);
    na_eputs(bufaddr(vd_m_eps2), 16);
    na_enum(ep_len);
    na_eput(10);
    na_eflush();
    // stream namespace: union_unique("TEMPO", "_P2P") || "_STREAM"
    let ns = bufaddr(vd_nsp);
    store8(ns, 5);
    i = 0;
    while i < 5 fuel 5 {
        store8(ns + 1 + i, vd_ns[i]);
        i = i + 1;
    }
    let suf = bufaddr(vd_suf);
    store8(suf, 95);
    store8(suf + 1, 80);
    store8(suf + 2, 50);
    store8(suf + 3, 80);
    store8(suf + 4, 95);
    store8(suf + 5, 83);
    store8(suf + 6, 84);
    store8(suf + 7, 82);
    store8(suf + 8, 69);
    store8(suf + 9, 65);
    store8(suf + 10, 77);
    i = 0;
    while i < 11 fuel 11 {
        store8(ns + 6 + i, load8(suf + i));
        i = i + 1;
    }
    npv_init(sk, ns, 17, bufaddr(vd_keys), vd_npeer, gme);
    np_listen(0);
    fr_init();
    keccak_init();
    rv_init(sk_now_ms());
    sq_init();
    rv_trace = vd_verbose;
    dk_init(sk, bufaddr(vd_mypk));
    sx_mem_init();
    vd_node_start(gen);
    x4_warm();
    let now = sk_now_ms();
    if hs == 1 {
        ep_cpy(bufaddr(vd_share), mem_sl(raw, 40, 1, 32), 32);
        vd_enter(0, gen, 1, now, 1);
        if vd_hasshare == 0 {
            vd_die(7);
            return 1;
        }
    } else {
        vd_enter(0, gen, 0, now, 1);
        na_eputs(bufaddr(vd_m_join), 64);
        na_enum(vd_epoch);
        na_eput(10);
        na_eflush();
    }
    tfv_start = now;
    tfv_last_stat = now;
    tfv_last_tick = now;
    tfv_burst = 0;
    tfv_ihot = 0;
    tfv_ready = 1;
    return 0;
}

// One turn of drivers/sx_validator.tl's main loop (its body, with np_poll
// never waiting): 1 when a message was handled.
fn tfv_turn() -> u64 {
    tfv_turns = wadd(tfv_turns, 1);
    let got = np_poll(0);
    let now = sk_now_ms();
    if got == 0 || tfv_burst >= VD_BURST {
        tfv_burst = 0;
        tfv_ihot = vd_node_intake(now);
        now = sk_now_ms();
    } else {
        tfv_burst = wadd(tfv_burst, 1);
    }
    vd_node_idle(now);
    if got == 1 {
        let mn = np_len;
        let m = np_msg_sl(mn);
        if np_ch == 0 {
            vd_on_vote(now, m, mn);
        } else if np_ch == 1 {
            vd_on_cert(now, m, mn);
        } else if np_ch == 2 {
            vd_ch2 = wadd(vd_ch2, 1);
            if sq_decode(m, mn) == 1 {
                if sq_kind == 0 {
                    let sk2 = sq_answer(np_epoch, m);
                    np_send(np_from, 2, np_epoch, sq_txb(), sk2);
                } else if np_epoch == vd_epoch && sq_on_resp(np_from, now) == 3 {
                    let sl2 = sq_len;
                    vd_on_srcert(now, mem_sl(m, mn, sq_off, sl2), sl2);
                }
            }
        } else if np_ch == 3 {
            vd_ch3 = wadd(vd_ch3, 1);
            vd_rx3(mn);
            if vd_drop3 == 0 {
                vd_on_block(now, m, mn);
            }
        } else if np_ch == 4 {
            vd_ch4 = wadd(vd_ch4, 1);
            let rr = rv_on_msg(np_from, m, mn, now);
            if rr == 2 {
                let bl = rv_len;
                vd_on_block(now, mem_sl(m, mn, rv_off, bl), bl);
            } else if rr == 3 {
                vd_on_notar(now, m, mn);
            } else if rr == 4 {
                vd_on_bf(now, m, mn);
            }
        } else if np_ch == 5 {
            vd_ch5 = wadd(vd_ch5, 1);
            if np_epoch == dk_epoch {
                let rk = dk_on_msg(vd_key(np_from), m, mn);
                if rk > 0 {
                    np_send(np_from, 5, dk_epoch, mem_sl(dk_reply_m(), 128, 0, rk), rk);
                }
            }
        } else if np_ch == 6 && mn >= 2 && load8(m) == VD_ES_TAG && load8(m + 1) == 1 {
            vd_es_in(now, m, mn);
        } else if np_ch == 6 {
            vd_node_tx_in(m, mn);
        } else {
            vd_choth = wadd(vd_choth, 1);
        }
        vd_flush();
        vd_seed_drain(now);
        vd_nmsg = wadd(vd_nmsg, 1);
        if (vd_nmsg & 3) == 0 {
            vq_check();
        }
    } else {
        vq_check();
    }
    if cct_drain(now) > 0 {
        vd_flush();
    }
    if vd_epoch_tick(now) == 1 {
        vd_flush();
    }
    vd_deal_tick(now);
    vd_alone_tick(now);
    let tmo = tfv_tmo;
    let gen0 = vd_epoch == 0 && vd_fin == 0 && sx_view[0] <= 1 && now >= wadd(tfv_start, wmul(2, tmo));
    if vd_hasshare == 1 && sx_passive[0] == 1 && vd_active_from == 0 && (vd_fin > vd_ep_fin || vd_cert_ok > 0 || gen0) {
        sx_passive[0] = 0;
        sx_deadline[0] = wadd(now, tmo);
        vd_active_from = sx_view[0];
        na_eputs(bufaddr(vd_m_act), 32);
        na_enum(vd_active_from);
        na_eput(10);
        na_eflush();
    }
    rv_tick(now);
    vd_sync(now);
    vd_sr_tick(now);
    let nl = 0;
    while nl < RV_LOCAL_TICK fuel RV_LOCAL_TICK {
        if rv_local() == 0 {
            break;
        }
        let ll = rv_llen;
        vd_on_block(now, mem_sl(rv_lbufg(), RV_LBUFN, wsub(rv_lblk, rv_lbufg()), ll), ll);
        nl = nl + 1;
    }
    if now >= wadd(tfv_last_tick, 50) {
        tfv_last_tick = now;
        sx_on_timeout(now);
        vd_flush();
        vd_seed_drain(now);
    }
    if sx_jlen[0] > SX_JCAP / 2 {
        let v0 = 0;
        let sv = sx_view[0];
        if sv > SX_W {
            v0 = sv - SX_W;
        }
        sx_compact(0, v0);
    }
    if now >= wadd(tfv_last_stat, 10000) {
        tfv_last_stat = now;
        vd_stats();
    }
    return got;
}

// "k":v, (the comma first unless first)
@span(k, kn) fn tfv_kv(k: u64, kn: u64, v: u64, first: u64) -> u64 {
    if first == 0 {
        tf_rec_u8(',');
    }
    tf_rec_u8(34);
    tf_rec_mem(k, kn);
    tf_rec_u8(34);
    tf_rec_u8(':');
    return tf_rec_dec(v);
}

var tfv_k: [u8; 192] = "readyviewfinfin_mineepochconnsnotarizenullifyfinalizevotes_inbls_okbls_badcerts_okcerts_badblocksverify_okverify_nostepsturnsmax_turnsbytes_inbytes_outrecords_outaccepts";

fn tfv_status() -> u64 {
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 0;
    }
    let k = bufaddr(tfv_k);
    tf_rec_u8('{');
    tfv_kv(k, 5, tfv_ready, 1);
    tfv_kv(k + 5, 4, sx_view[0], 0);
    tfv_kv(k + 9, 3, vd_fin, 0);
    tfv_kv(k + 12, 8, vd_fin_mine, 0);
    tfv_kv(k + 20, 5, vd_epoch, 0);
    tfv_kv(k + 25, 5, np_connected(), 0);
    tfv_kv(k + 30, 8, vd_sent[0], 0);
    tfv_kv(k + 38, 7, vd_sent[1], 0);
    tfv_kv(k + 45, 8, vd_sent[2], 0);
    tfv_kv(k + 53, 8, vd_vin, 0);
    tfv_kv(k + 61, 6, vd_bls_ok, 0);
    tfv_kv(k + 67, 7, vd_bls_bad, 0);
    tfv_kv(k + 74, 8, vd_cert_ok, 0);
    tfv_kv(k + 82, 9, vd_cert_bad, 0);
    tfv_kv(k + 91, 6, vd_blocks, 0);
    tfv_kv(k + 97, 9, vd_ver_ok, 0);
    tfv_kv(k + 106, 9, vd_ver_no, 0);
    tfv_kv(k + 115, 5, tfv_steps, 0);
    tfv_kv(k + 120, 5, tfv_turns, 0);
    tfv_kv(k + 125, 9, tfv_maxturns, 0);
    tfv_kv(k + 134, 8, np_bytes_in, 0);
    tfv_kv(k + 142, 9, np_bytes_out, 0);
    tfv_kv(k + 151, 11, np_sent, 0);
    tfv_kv(k + 162, 7, np_accepts, 0);
    tf_rec_u8('}');
    return tf_rec_close();
}

fn tfs_step(kind: u64, len: u64) -> u64 {
    tf_out_reset();
    if len > TF_IN_CAP || tfv_ready == 0 {
        tf_halt(3);
        return 0;
    }
    tfv_steps = wadd(tfv_steps, 1);
    let now = sk_now_ms();
    if kind == TF_EV_RPC && len >= 10 && tf_in_find(len, bufaddr(tfv_s_status), 10) != TF_NONE {
        tfv_status();
        return tf_out_len();
    }
    if kind == TF_EV_CONN_OPEN && len >= 4 {
        pcf_open(tf_in_le32(0), now);
    } else if kind == TF_EV_CONN_DATA && len >= 4 {
        pcf_data(tf_in_le32(0), len, now);
    } else if kind == TF_EV_CONN_CLOSE && len >= 4 {
        pcf_close(tf_in_le32(0));
    }
    let k = 0;
    while k < TFV_TURNS fuel TFV_TURNS {
        k = k + 1;
        if tfv_turn() == 0 {
            break;
        }
    }
    if k > tfv_maxturns {
        tfv_maxturns = k;
    }
    tf_emit_alarm(wmul(wadd(sk_now_ms(), tfv_tick), 1000000));
    return tf_out_len();
}
