// Replay harness, decode stage (built from rt.tl node/hex.tl crypto/keccak.tl
// node/rlp.tl node/codec.tl node/tempo.tl node/vectors.tl
// drivers/node_replay.tl). Reads
// vectors fetched from a Tempo RPC on stdin:
//
//   B <number> <block hash hex> <tx count>
//   T <tx hash hex>                 (one per transaction)
//   R <debug_getRawBlock hex>
//
// decodes each block into typed Tempo fields, re-encodes it from those
// fields, and checks: re-encoded bytes == raw bytes, keccak(header) == block
// hash, keccak(each tx's EIP-2718 bytes) == its hash; and that the two-pass
// encoder (codec.tl enc_field2, tempo.tl enc_tx_2718_2) writes the same bytes
// as enc_field for the block, its header and each tx (enc2, one per item).
// Prints one line per failure and a summary line.

var n_blocks: u64;
var n_decoded: u64;
var n_identical: u64;
var n_hash_ok: u64;
var n_txs: u64;
var n_tx_hash_ok: u64;
var n_ctx: u64;
var n_enc2: u64;
var rp_old: u64;
const RP_TXH = 2097152;   // MAX_TX * 32: txh's bytes
var rp_tmp: u64;    // arena: 64 bytes, a hash       // arena: the last enc_field output, ENC_CAP bytes
var cnt_ty: [u64; 256];
var bad_ty: [u64; 256];

fn report(num: u64, what: u64, a: u64, b: u64) -> u64 {
    put_lbl(7);
    put(' ');
    put_num(num);
    put(' ');
    put_lbl(what);
    put(' ');
    put_num(a);
    put(' ');
    put_num(b);
    put('\n');
    return 0;
}

// Copies the encoder's output aside (rp_old) and returns its length.
fn keep_old() -> u64 {
    let n = wp;
    if n > ENC_CAP {
        exit(4);
    }
    mem_copy(rp_old, wb, n);
    return n;
}

// The encoder's output against the n bytes kept by keep_old.
fn enc2_cmp(num: u64, n: u64) -> u64 {
    if wb == 0 || rp_old == 0 || n > ENC_CAP {
        exit(4);
    }
    if wp == n && mem_eq(wb, rp_old, n) == 1 {
        n_enc2 = wadd(n_enc2, 1);
    } else {
        report(num, 15, wp, n);
    }
    return 0;
}

@grant(decode) fn do_block(num: u64, ntx: u64, rawlen: u64) -> u64 {
    n_blocks = wadd(n_blocks, 1);
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    if raw == 0 || rawlen > RAW_CAP {
        exit(4);
    }
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, raw, rawlen);
    if e != 0 {
        report(num, 8, codec_err, wsub(codec_err_at, raw));
        return 0;
    }
    if rd_end != wadd(raw, rawlen) {
        report(num, 9, wsub(rd_end, raw), rawlen);
        return 0;
    }
    n_decoded = wadd(n_decoded, 1);
    // whole block
    enc_init();
    enc_field(DEC_DEP, 0);
    let no = keep_old();
    if wb == 0 || raw == 0 || rawlen > RAW_CAP {
        exit(4);
    }
    if wp == rawlen && mem_eq(wb, raw, rawlen) == 1 {
        n_identical = wadd(n_identical, 1);
    } else {
        report(num, 10, wp, rawlen);
    }
    enc_init();
    enc_field2(0);
    enc2_cmp(num, no);
    // header hash
    let hdr = fld(0, 0);
    if hdr >= POOL {
        exit(4);
    }
    if pl[hdr] > H_CTX {
        n_ctx = wadd(n_ctx, 1);
    }
    enc_init();
    enc_field(DEC_DEP, hdr);
    no = keep_old();
    enc_init();
    enc_field2(hdr);
    enc2_cmp(num, no);
    keccak256(rp_old, no, rp_tmp);
    if rp_tmp == 0 || bh == 0 {
        exit(4);
    }
    if mem_eq(rp_tmp, bh, 32) == 1 {
        n_hash_ok = wadd(n_hash_ok, 1);
    } else {
        report(num, 11, wp, 0);
    }
    // transactions
    let txs = fld(0, 1);
    if txs >= POOL || ntx > MAX_TX {
        exit(4);
    }
    if pl[txs] != ntx {
        report(num, 12, pl[txs], ntx);
        return 0;
    }
    let k = 0;
    while k < ntx fuel MAX_TX {
        let t = wadd(pv[txs], k);
        if t >= POOL {
            exit(4);
        }
        let ty = po[t];
        if ty > 255 {
            exit(4);
        }
        cnt_ty[ty] = wadd(cnt_ty[ty], 1);
        n_txs = wadd(n_txs, 1);
        enc_init();
        enc_tx_2718(t);
        no = keep_old();
        enc_init();
        enc_tx_2718_2(t);
        enc2_cmp(num, no);
        keccak256(rp_old, no, rp_tmp);
        if rp_tmp == 0 || txh == 0 {
            exit(4);
        }
        if mem_eq(rp_tmp, txh + k * 32, 32) == 1 {
            n_tx_hash_ok = wadd(n_tx_hash_ok, 1);
        } else {
            bad_ty[ty] = wadd(bad_ty[ty], 1);
            report(num, 13, k, ty);
        }
        k = k + 1;
    }
    return 0;
}

fn kv(w: u64, v: u64) -> u64 {
    put(' ');
    put_lbl(w);
    put('=');
    put_num(v);
    return 0;
}

fn main() -> u64 {
    hash_use_jit();                  // crypto/hash_jit.tl: generated keccak and sha256
    tempo_schemas();
    raw = nd_alloc(RAW_CAP);
    rp_tmp = nd_alloc(64);
    bh = nd_alloc(64);
    txh = nd_alloc(RP_TXH);
    rp_old = nd_alloc(ENC_CAP);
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
            nt = nt + 1;
        } else if tag == 'F' {
            if rp_tmp == 0 {
                exit(4);
            }
            get_hex(rp_tmp, 64);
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
    put_lbl(0);
    put('=');
    put_num(n_blocks);
    kv(1, n_decoded);
    kv(2, n_identical);
    kv(3, n_hash_ok);
    kv(4, n_ctx);
    kv(5, n_txs);
    kv(6, n_tx_hash_ok);
    kv(15, n_enc2);
    put('\n');
    let t = 0;
    while t < 256 fuel 256 {
        if cnt_ty[t] != 0 {
            put_lbl(14);
            put(' ');
            put_num(t);
            put(' ');
            put_num(cnt_ty[t]);
            put(' ');
            put_num(bad_ty[t]);
            put('\n');
        }
        t = t + 1;
    }
    flush();
    return 0;
}
