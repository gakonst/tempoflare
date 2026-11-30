// Transaction JSON check driver (lane rpc-tx). Built with the live
// follower's sources (scripts/node-follow/build.sh's list) and node/rpc_json.tl
// + node/rpc_tx.tl in place of drivers/node_follow.tl, by
// tests/node/rpc_tx/run.sh.
//
// Reads "R <raw block hex>" lines (debug_getRawBlock) on stdin; for each
// block decodes it, hashes its header (the block hash) and every
// transaction (keccak of its EIP-2718 bytes), recovers each sender
// (sighash.tl recover_sender) and prints one line per transaction: the
// object node/rpc_tx.tl's rpc_tx_json writes, as eth_getBlockByNumber(full)
// serves it. A block that does not decode prints "error <n> <codec error>".

var rc_bh: [u8; 32];     // block hash
var rc_th: [u8; 32];     // tx hash
var rc_from: [u8; 32];   // sender

@span(rb, RAW_CAP) @pre(rawlen <= RAW_CAP) fn rc_block(rb: u64, n: u64, rawlen: u64) -> u64 {
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, mem_sl(rb, RAW_CAP, 0, rawlen), rawlen);
    if e != 0 || rd_end < rb || rd_end - rb != rawlen {
        put('e');
        put(' ');
        put_num(n);
        put(' ');
        put_num(codec_err);
        put('\n');
        return 0;
    }
    let hdr = fld(0, 0);
    enc_init();
    enc_field(DEC_DEP, hdr);
    keccak256(wb, wp, bufaddr(rc_bh));
    let inner = fld(hdr, H_INNER);
    let number = pool_v(fld(inner, I_NUMBER));
    let ts = pool_v(fld(inner, I_TIMESTAMP));
    let basefee = 0;
    if pool_l(inner) > I_BASE_FEE {
        basefee = pool_v(fld(inner, I_BASE_FEE));
    }
    let txs = fld(0, 1);
    let ntx = pool_l(txs);
    let t0 = pool_v(txs);
    let k = 0;
    while k < ntx && k < MAX_TX fuel MAX_TX {
        if t0 > 18446744073709551615 - k {
            break;
        }
        let t = t0 + k;
        rpc_tx_hash(t, bufaddr(rc_th));
        let i = 0;
        while i < 20 fuel 20 {
            rc_from[i] = 0;
            i = i + 1;
        }
        recover_sender(t, bufaddr(rc_from));
        rj_init();
        rx_kid_ok = tx_keyid(t, bufaddr(rx_kid));
        rpc_tx_json(t, bufaddr(rc_th), bufaddr(rc_from), bufaddr(rc_bh), number, ts, k, basefee);
        let m = rj_mem();
        let j = 0;
        while j < rj_n && j < RJ_CAP fuel RJ_CAP {
            put(span_ld8(m, RJ_CAP, j));
            j = j + 1;
        }
        put('\n');
        k = k + 1;
    }
    flush();
    return 0;
}

fn main() -> u64 {
    hash_use_jit();
    tempo_schemas();
    let rb = nd_alloc(RAW_CAP);
    raw = rb;
    read_in();
    let n = 0;
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'R' {
            let len = get_hex(rb, RAW_CAP);
            if len > RAW_CAP {
                exit(1);
            }
            rc_block(rb, n, len);
            if n < it {
                n = n + 1;
            }
        } else {
            skip_line();
        }
    }
    flush();
    return 0;
}
