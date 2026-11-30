// dec_field's fast paths (codec.tl) against dec_field_strict (built like
// drivers/node_replay.tl; no input): every leaf kind the fast paths take
// (FieldKind.Fix, FieldKind.U64, FieldKind.Uint, FieldKind.Bytes, FieldKind.OptFix at several sizes), at every first
// byte, with second bytes at the canonical edges (0x00, 0x01, 0x7f, 0x80,
// 0xff) and every limit from the item's start to 60 bytes past it: the same
// error, error position, pool slot (kind, value, span, present flag) and,
// on success, the same end. Prints "dec fast checks=N mismatches=M" and
// exits 1 on any mismatch.

var df_m: [u8; 32] = "dec fast checks=";
var df_m2: [u8; 16] = " mismatches=";
var df_m3: [u8; 16] = "mismatch ";
var df_buf: u64;
var df_checks: u64;
var df_bad: u64;
var df_kind: [u64; 16];
var df_arg: [u64; 16];
var df_second: [u64; 8];
const DF_NK = 12;
const DF_SENT = 0x5a5a5a5a5a5a5a5a;

@span(p, n) @pre(n <= 32) fn df_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && load8(p + i) != 0 fuel 32 {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

fn df_fill(i: u64) -> u64 {
    pk[i] = DF_SENT;
    pv[i] = DF_SENT;
    po[i] = DF_SENT;
    pl[i] = DF_SENT;
    pp[i] = DF_SENT;
    return 0;
}

// Kind k at buf[0..lim) both ways (slots 1 and 2).
fn df_check(k: u64, lim: u64) -> u64 {
    let kind = FieldKind(df_kind[k]);
    let arg = df_arg[k];
    if df_buf == 0 || lim > 256 {
        exit(1);
    }
    pn = 3;
    df_fill(1);
    df_fill(2);
    codec_err = 0;
    codec_err_at = 0;
    rd_end = DF_SENT;
    let e1 = dec_field(DEC_DEP, kind, arg, 1, df_buf, lim);
    let c1 = codec_err;
    let a1 = codec_err_at;
    let r1 = rd_end;
    codec_err = 0;
    codec_err_at = 0;
    rd_end = DF_SENT;
    let e2 = dec_field_strict(DEC_DEP, kind, arg, 2, df_buf, lim);
    df_checks = wadd(df_checks, 1);
    let ok = 1;
    if e1 != e2 || c1 != codec_err || a1 != codec_err_at {
        ok = 0;
    }
    if e1 == 0 && r1 != rd_end {
        ok = 0;
    }
    if pk[1] != pk[2] || pv[1] != pv[2] || po[1] != po[2] || pl[1] != pl[2] || pp[1] != pp[2] {
        ok = 0;
    }
    if ok == 0 {
        df_bad = wadd(df_bad, 1);
        df_puts(df_m3, 16);
        put_num(k);
        put(' ');
        put_num(load8(df_buf));
        put(' ');
        put_num(load8(df_buf + 1));
        put(' ');
        put_num(lim);
        put('\n');
    }
    return ok;
}

fn main() -> u64 {
    df_buf = nd_alloc(256);
    if df_buf == 0 {
        exit(1);
    }
    df_kind[0] = FieldKind.Fix; df_arg[0] = 2;
    df_kind[1] = FieldKind.Fix; df_arg[1] = 20;
    df_kind[2] = FieldKind.Fix; df_arg[2] = 32;
    df_kind[3] = FieldKind.Fix; df_arg[3] = 55;
    df_kind[4] = FieldKind.U64; df_arg[4] = 0;
    df_kind[5] = FieldKind.Uint; df_arg[5] = 1;
    df_kind[6] = FieldKind.Uint; df_arg[6] = 16;
    df_kind[7] = FieldKind.Uint; df_arg[7] = 32;
    df_kind[8] = FieldKind.Bytes; df_arg[8] = 0;
    df_kind[9] = FieldKind.OptFix; df_arg[9] = 20;
    df_kind[10] = FieldKind.Fix; df_arg[10] = 1;
    df_kind[11] = FieldKind.OptFix; df_arg[11] = 1;
    df_second[0] = 0x00; df_second[1] = 0x01; df_second[2] = 0x7f;
    df_second[3] = 0x80; df_second[4] = 0xff;
    let i = 2;
    while i < 256 fuel 256 {
        store8(df_buf + i, 0x80 + i % 0x7f);
        i = i + 1;
    }
    let b = 0;
    while b < 256 fuel 256 {
        store8(df_buf, b);
        let s = 0;
        while s < 5 fuel 5 {
            store8(df_buf + 1, df_second[s]);
            let lim = 0;
            while lim <= 60 fuel 61 {
                let k = 0;
                while k < DF_NK fuel 16 {
                    df_check(k, lim);
                    k = k + 1;
                }
                lim = lim + 1;
            }
            s = s + 1;
        }
        b = b + 1;
    }
    df_puts(df_m, 32);
    put_num(df_checks);
    df_puts(df_m2, 16);
    put_num(df_bad);
    put('\n');
    flush();
    if df_bad != 0 {
        exit(1);
    }
    return 0;
}
