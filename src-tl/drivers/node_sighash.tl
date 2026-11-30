// Sighash driver (built from rt.tl node/hex.tl crypto/keccak.tl node/rlp.tl
// node/codec.tl node/tempo.tl node/sig.tl node/sighash.tl
// node/vectors.tl drivers/node_sighash.tl). Reads the replay vectors on stdin (B / T / R
// lines, see node_replay.tl), optionally with "F <sender address>" after a T
// line, and prints per transaction:
//
//   sighash <tx hash> <type> <signing hash> <sig type> <v> <r> <s>
//   feepay <tx hash> <fee payer hash> <v> <r> <s>     (0x76 with a fee payer
//                                                      and a known sender)
//
// sig type: 0 secp256k1, 1 P256, 2 WebAuthn, 3/4 keychain V1/V2 (followed by
// ':' and the inner type), 5 configurable account. v is the y parity. For
// each 0x76 signature it re-encodes the typed fields and compares bytes.

const SH_TXH = 2097152;   // MAX_TX * 32: txh's bytes
const SH_FRM = 1310720;   // MAX_TX * 20: frm's bytes
var frm: u64;
var sh_tmp: u64;          // 64 bytes: a hash
var sh_rb: u64;           // 32 bytes: the printed r
var sh_sb: u64;           // 32 bytes: the printed s
var has_from: [u64; MAX_TX];

var n_blocks: u64;
var n_bad_blocks: u64;
var n_txs: u64;
var n_sig_reenc: u64;
var n_sig_reenc_bad: u64;
var n_keyauth: u64;
var n_auths: u64;
var n_feepay: u64;
var cnt_ty: [u64; 256];
var cnt_sig: [u64; 8];
var snd_ok: [u64; 256];
var snd_bad: [u64; 256];
var snd_unav: [u64; 256];
var snd: u64;
var snd2: u64;
var n_ka_ok: u64;
var n_ka_bad: u64;
var n_ka_unav: u64;
var n_a7702: u64;
var n_auth_ok: u64;
var n_auth_bad: u64;

// One authorization's authority: prints 'auth|tauth <tx hash> <index>
// <authority>' (or the error code) and counts it.
fn put_auth(w: u64, k: u64, i: u64, e: u64) -> u64 {
    if k >= MAX_TX || txh == 0 || snd2 == 0 {
        exit(4);
    }
    put_slbl(w);
    put_h(txh + k * 32, 32);
    put(' ');
    put_num(i);
    if e == 0 {
        n_auth_ok = wadd(n_auth_ok, 1);
        put_h(snd2, 20);
    } else {
        n_auth_bad = wadd(n_auth_bad, 1);
        put(' ');
        put('e');
        put_num(e);
    }
    put('\n');
    return 0;
}

// Authorizations of tx t (k-th in its block): EIP-7702 authority recovery,
// Tempo authorization authorities, and the key authorization's signer, which
// must be the tx's account (the root key authorizes the access key).
fn do_auths(t: u64, k: u64) -> u64 {
    if k >= MAX_TX {
        exit(4);
    }
    let s = pool_v(t);
    if TxType(pool_o(t)) == TxType.Eip7702 {
        let l = fld(s, 9);
        let nl = pool_l(l);
        if nl > 65536 || snd2 == 0 {
            exit(4);
        }
        let i = 0;
        while i < nl fuel 65536 {
            n_a7702 = wadd(n_a7702, 1);
            if snd2 == 0 {
                exit(4);
            }
            put_auth(15, k, i, auth7702_authority(wadd(pool_v(l), i), snd2));
            i = i + 1;
        }
    }
    if TxType(pool_o(t)) != TxType.Tempo {
        return 0;
    }
    let l2 = fld(s, T_AUTHS);
    let nl2 = pool_l(l2);
    if nl2 > 65536 {
        exit(4);
    }
    let j = 0;
    while j < nl2 fuel 65536 {
        if snd2 == 0 {
            exit(4);
        }
        put_auth(16, k, j, tauth_authority(wadd(pool_v(l2), j), snd2));
        j = j + 1;
    }
    let ka = fld(s, T_KEYAUTH);
    if pool_p(ka) == 1 && has_from[k] == 1 {
        if snd2 == 0 {
            exit(4);
        }
        let e = keyauth_signer(ka, snd2);
        if snd2 == 0 || frm == 0 || txh == 0 {
            exit(4);
        }
        if e == 1 {
            n_ka_unav = wadd(n_ka_unav, 1);
        } else if e == 0 && mem_eq(snd2, frm + k * 20, 20) == 1 {
            n_ka_ok = wadd(n_ka_ok, 1);
        } else {
            n_ka_bad = wadd(n_ka_bad, 1);
            put_slbl(13);
            put(' ');
            put_slbl(7);
            put_h(txh + k * 32, 32);
            put(' ');
            put_num(e);
            put('\n');
        }
    }
    return 0;
}

var slbl: [u8; 256] = "sighash feepay blocks bad txs sig_reenc_ok sig_reenc_bad keyauth auths feepayers type sig fail sender_bad senders auth tauth keyauth_ok keyauth_bad keyauth_unavail auths7702 authority_ok authority_bad ";

fn put_slbl(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 256 fuel 256 {
        if slbl[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 256 && slbl[i] != ' ' fuel 256 {
        put(slbl[i]);
        i = i + 1;
    }
    return 0;
}

@span(a, n) @pre(n <= 32) fn put_h(a: u64, n: u64) -> u64 {
    put(' ');
    put('0');
    put('x');
    return put_hex(a, n);
}

fn kv(w: u64, v: u64) -> u64 {
    put(' ');
    put_slbl(w);
    put('=');
    put_num(v);
    return 0;
}

@grant(decode) fn do_tx(t: u64, k: u64) -> u64 {
    if k >= MAX_TX {
        exit(4);
    }
    let tyn = pool_o(t);
    if tyn > 255 {
        exit(4);
    }
    let ty = TxType(tyn);
    let s = pool_v(t);
    cnt_ty[tyn] = wadd(cnt_ty[tyn], 1);
    n_txs = wadd(n_txs, 1);
    let e = tx_sighash(t, sh_tmp);
    if e != 0 {
        put_slbl(12);
        put(' ');
        put_num(e);
        put('\n');
        return 0;
    }
    let st = 0;
    let par = sh_recid;
    if sh_r == 0 || sh_s == 0 || sh_rb == 0 || sh_sb == 0 {
        exit(4);
    }
    hd_copy(sh_rb, sh_r, 32);
    hd_copy(sh_sb, sh_s, 32);
    if ty == TxType.Tempo {
        let f = fld(s, T_SIG);
        let fl = pool_l(f);
        let fa = pool_span(f, fl);
        e = sig_parse(DEC_DEP, fa, fl, SigMode.Tempo);
        if e != 0 {
            put_slbl(12);
            put(' ');
            put_num(e);
            put('\n');
            return 0;
        }
        st = sg_type;
        if st >= 8 {
            exit(4);
        }
        cnt_sig[st] = wadd(cnt_sig[st], 1);
        par = 0;
        if sg_prim == SigType.Secp {
            par = sg_par;
        }
        // r and s lie in the signature's bytes (sig_parse)
        let ra = mem_sl(fa, fl, wsub(sg_r, fa), 32);
        let sa = mem_sl(fa, fl, wsub(sg_s, fa), 32);
        if sh_rb == 0 || sh_sb == 0 {
            exit(4);
        }
        hd_copy(sh_rb, ra, 32);
        hd_copy(sh_sb, sa, 32);
        enc_init();
        sig_encode(fa, fl);
        if wb == 0 {
            exit(4);
        }
        if wp == fl && fl <= ENC_CAP && mem_eq(wb, fa, fl) == 1 {
            n_sig_reenc = wadd(n_sig_reenc, 1);
        } else {
            n_sig_reenc_bad = wadd(n_sig_reenc_bad, 1);
        }
        if pool_p(fld(s, T_KEYAUTH)) == 1 {
            n_keyauth = wadd(n_keyauth, 1);
        }
        n_auths = wadd(n_auths, pool_l(fld(s, T_AUTHS)));
    }
    if txh == 0 || sh_tmp == 0 {
        exit(4);
    }
    put_slbl(0);
    put_h(txh + k * 32, 32);
    put(' ');
    put_num(ty);
    put_h(sh_tmp, 32);
    put(' ');
    put_num(st);
    if st == SigType.Keychain || st == SigType.Keychain2 {
        put(':');
        put_num(sg_prim);
    }
    put(' ');
    put_num(par);
    if st == SigType.Config {
        put(' ');
        put('-');
        put(' ');
        put('-');
    } else {
        if sh_rb == 0 || sh_sb == 0 {
            exit(4);
        }
        put_h(sh_rb, 32);
        put_h(sh_sb, 32);
    }
    put('\n');
    if ty == TxType.Tempo && pool_p(fld(s, T_FEE_PAYER)) == 1 {
        n_feepay = wadd(n_feepay, 1);
        if has_from[k] == 1 {
            if frm == 0 {
                exit(4);
            }
            tx_fee_payer_hash(t, frm + k * 20, sh_tmp);
            if txh == 0 || sh_tmp == 0 || sh_r == 0 || sh_s == 0 {
                exit(4);
            }
            put_slbl(1);
            put_h(txh + k * 32, 32);
            put_h(sh_tmp, 32);
            put(' ');
            put_num(sh_recid);
            put_h(sh_r, 32);
            put_h(sh_s, 32);
            put('\n');
        }
    }
    // Sender recovery against the RPC's from (F lines).
    if has_from[k] == 1 {
        if snd == 0 {
            exit(4);
        }
        let rs = recover_sender(t, snd);
        if snd == 0 || frm == 0 || txh == 0 {
            exit(4);
        }
        if rs == 1 {
            snd_unav[tyn] = wadd(snd_unav[tyn], 1);
        } else if rs == 0 && mem_eq(snd, frm + k * 20, 20) == 1 {
            snd_ok[tyn] = wadd(snd_ok[tyn], 1);
        } else {
            snd_bad[tyn] = wadd(snd_bad[tyn], 1);
            put_slbl(13);
            put_h(txh + k * 32, 32);
            put(' ');
            put_num(ty);
            put(' ');
            put_num(rs);
            put('\n');
        }
    }
    do_auths(t, k);
    return 0;
}

fn do_block(num: u64, ntx: u64, rawlen: u64) -> u64 {
    n_blocks = wadd(n_blocks, 1);
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    if raw == 0 || rawlen > RAW_CAP {
        exit(4);
    }
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, raw, rawlen);
    if e != 0 || rd_end != wadd(raw, rawlen) {
        n_bad_blocks = wadd(n_bad_blocks, 1);
        put_slbl(12);
        put(' ');
        put_num(num);
        put(' ');
        put_num(codec_err);
        put(' ');
        put_num(wsub(codec_err_at, raw));
        put('\n');
        return 0;
    }
    let txs = fld(0, 1);
    let m = pool_l(txs);
    if ntx < m {
        m = ntx;
    }
    if m > MAX_TX {
        exit(4);
    }
    let k = 0;
    while k < m fuel MAX_TX {
        do_tx(wadd(pool_v(txs), k), k);
        flush();
        k = k + 1;
    }
    return 0;
}

fn main() -> u64 {
    hash_use_jit();                  // crypto/hash_jit.tl: generated keccak and sha256
    tempo_schemas();
    raw = nd_alloc(RAW_CAP);
    sh_tmp = nd_alloc(64);
    sh_rb = nd_alloc(32);
    sh_sb = nd_alloc(32);
    bh = nd_alloc(64);
    txh = nd_alloc(SH_TXH);
    frm = nd_alloc(SH_FRM);
    snd = nd_alloc(32);
    snd2 = nd_alloc(32);
    read_in();
    let num = 0;
    let ntx = 0;
    let nt = 0;
    let lines = 0;
    while lines < IN_CAP fuel IN_CAP {
        lines = lines + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'C' || tag == 'G' {
            skip_line();
        } else if tag == 'B' {
            num = get_dec();
            if bh == 0 {
                exit(4);
            }
            get_hex(bh, 64);
            ntx = get_dec();
            nt = 0;
        } else if tag == 'T' {
            if nt >= MAX_TX {
                exit(6);
            }
            if txh == 0 {
                exit(4);
            }
            get_hex(txh + nt * 32, 32);
            has_from[nt] = 0;
            nt = nt + 1;
        } else if tag == 'F' {
            if nt > MAX_TX || frm == 0 {
                exit(6);
            }
            if nt > 0 {
                get_hex(frm + (nt - 1) * 20, 20);
                has_from[nt - 1] = 1;
            }
        } else if tag == 'A' || tag == 'S' || tag == 'W' || tag == 'H' || tag == 'X' || tag == 'Y' || tag == 'Z' {
            skip_line();
        } else if tag == 'R' {
            if raw == 0 {
                exit(4);
            }
            let n = get_hex(raw, RAW_CAP);
            do_block(num, ntx, n);
            flush();
        } else {
            exit(4);
        }
    }
    put_slbl(2);
    put('=');
    put_num(n_blocks);
    kv(3, n_bad_blocks);
    kv(4, n_txs);
    kv(5, n_sig_reenc);
    kv(6, n_sig_reenc_bad);
    kv(7, n_keyauth);
    kv(8, n_auths);
    kv(9, n_feepay);
    kv(20, n_a7702);
    kv(21, n_auth_ok);
    kv(22, n_auth_bad);
    kv(17, n_ka_ok);
    kv(18, n_ka_bad);
    kv(19, n_ka_unav);
    put('\n');
    let t = 0;
    while t < 256 fuel 256 {
        if cnt_ty[t] != 0 {
            put_slbl(10);
            put(' ');
            put_num(t);
            put(' ');
            put_num(cnt_ty[t]);
            put('\n');
        }
        t = t + 1;
    }
    t = 0;
    while t < 256 fuel 256 {
        if snd_ok[t] != 0 || snd_bad[t] != 0 || snd_unav[t] != 0 {
            put_slbl(14);
            put(' ');
            put_num(t);
            put(' ');
            put_num(snd_ok[t]);
            put(' ');
            put_num(snd_bad[t]);
            put(' ');
            put_num(snd_unav[t]);
            put('\n');
        }
        t = t + 1;
    }
    t = 0;
    while t < 8 fuel 8 {
        if cnt_sig[t] != 0 {
            put_slbl(11);
            put(' ');
            put_num(t);
            put(' ');
            put_num(cnt_sig[t]);
            put('\n');
        }
        t = t + 1;
    }
    flush();
    return 0;
}
