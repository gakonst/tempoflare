// Offline check of node/fin.tl (tests/node/fin/run.sh): reads lines
//   C <chain id>            E <epoch length>
//   K <extra data hex>      an epoch's DKG outcome (trust anchor, or
//                           genesis): decoded and registered
//   Z <number> <block hash> <certificate hex>   verified (nfin_verify)
//   X <number> <extra data hex>                 the boundary block's
//       outcome, registered only when that block's certificate verified
// and prints one "outcome" line per K / X, one "cert" line per certificate
// that is not ok, and a "fin" summary; "fin_time" (wall time per
// certificate) is the only line that varies between runs.

var fz_ts: [u8; 16];    // clock_gettime's timespec
var fz_cert: u64;
var fz_hash: u64;
var fz_x: u64;
var fz_ok_num: u64;
var fz_have_ok: u64;
var fz_n: u64;
var fz_ok: u64;
var fz_bad: u64;
var fz_na: u64;
var fz_us: u64;
var fz_max: u64;
var fz_w: [u8; 256] = "outcome epoch kind bad new reshare full total coeffs players next_full identity cert number fin ok na certs lines fin_time verify_us_avg verify_us_max at ";

fn fz_now() -> u64 {
    let p = bufaddr(fz_ts);
    syscall6(228, 0, p, 0, 0, 0, 0);
    return wadd(wmul(mem_get_le64(p), 1000000), mem_get_le64(p + 8) / 1000);
}

fn fz_word(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 256 fuel 256 {
        if fz_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 256 && fz_w[i] != ' ' fuel 256 {
        put(fz_w[i]);
        i = i + 1;
    }
    return 0;
}

fn fz_kv(k: u64, v: u64) -> u64 {
    put(' ');
    fz_word(k);
    put('=');
    put_num(v);
    return 0;
}

@span(a, n) fn fz_outcome(at: u64, a: u64, n: u64) -> u64 {
    let r = nfin_learn(a, n);
    fz_word(0);
    fz_kv(22, at);
    if r == 0 {
        put(' ');
        fz_word(2);
        put('=');
        fz_word(3);
        put('\n');
        return 0;
    }
    fz_kv(1, nfin_o_epoch);
    put(' ');
    fz_word(2);
    put('=');
    fz_word(3 + r);
    fz_kv(7, nfin_o_total);
    fz_kv(8, nfin_o_coeffs);
    fz_kv(9, nfin_o_players);
    fz_kv(10, nfin_o_next_full);
    put(' ');
    fz_word(11);
    put('=');
    // the identity lies in the outcome's bytes (nfin_learn)
    put_hex(mem_sl(a, n, wsub(nfin_o_id, a), 96), 96);
    put('\n');
    return 0;
}

fn main() -> u64 {
    read_in();
    fz_cert = nd_alloc(4096);
    fz_hash = nd_alloc(64);
    fz_x = nd_alloc(65536);
    bls_init();
    curve_init();
    pairing_init();
    h2c_init();
    nfin_init();
    let elen = 21600;
    let lines = 0;
    while lines < IN_CAP fuel IN_CAP {
        lines = lines + 1;
        if fz_cert == 0 || fz_hash == 0 || fz_x == 0 {
            exit(4);
        }
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'C' {
            nfin_chain = get_dec();
        } else if tag == 'E' {
            elen = get_dec();
        } else if tag == 'K' {
            let n = get_hex(fz_x, 65536);
            fz_outcome(0, fz_x, n);
        } else if tag == 'X' {
            let num = get_dec();
            let n = get_hex(fz_x, 65536);
            if fz_have_ok == 1 && fz_ok_num == num {
                fz_outcome(num, fz_x, n);
            }
        } else if tag == 'Z' {
            let num = get_dec();
            get_hex(fz_hash, 64);
            let n = get_hex(fz_cert, 4096);
            let t0 = fz_now();
            if fz_cert == 0 || fz_hash == 0 || n > 4096 {
                exit(4);
            }
            let v = nfin_verify(fz_cert, n, fz_hash, num, elen);
            let dt = wsub(fz_now(), t0);
            fz_n = wadd(fz_n, 1);
            fz_have_ok = 0;
            if v == 0 {
                fz_ok = wadd(fz_ok, 1);
                fz_have_ok = 1;
                fz_ok_num = num;
                fz_us = wadd(fz_us, dt);
                if dt > fz_max {
                    fz_max = dt;
                }
            } else {
                fz_word(12);
                fz_kv(13, num);
                put(' ');
                fz_word(14);
                put('=');
                if v == 1 {
                    fz_bad = wadd(fz_bad, 1);
                    fz_word(3);
                } else {
                    fz_na = wadd(fz_na, 1);
                    fz_word(16);
                }
                put('\n');
            }
        } else {
            skip_line();
        }
    }
    fz_word(14);
    fz_kv(17, fz_n);
    fz_kv(15, fz_ok);
    fz_kv(3, fz_bad);
    fz_kv(16, fz_na);
    fz_kv(18, nfin_n_lines);
    put('\n');
    fz_word(19);
    if fz_ok > 0 {
        fz_kv(20, fz_us / fz_ok);
        fz_kv(21, fz_max);
    }
    put('\n');
    flush();
    return 0;
}
