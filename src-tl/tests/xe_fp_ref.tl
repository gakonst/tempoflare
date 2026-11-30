// tests/xe_fp_ref: node/import.tl's imp_fp_call for the calls src-tl/tests/xe_fp.tl
// makes. Built with the follower's sources by tests/xe/fp.sh: reads "Q <to>
// <sender> <input>" lines (hex) on stdin and prints, for each, "F <to>
// <sender> <input bytes> <input> <entries or N> <entries>" (gen0's 128-byte
// entries in hex; N when the call runs no spec-defined op; the count alone
// past 8 entries, which admission does not keep): tests/xe/fp_ref.txt.

var xr_to: [u8; 20];
var xr_sn: [u8; 20];
var xr_in: [u8; 256];
var xr_out: [u8; 6144];
var xr_p: u64;

@total fn xr_hex(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    return 16;
}

@total fn xr_skip() -> u64 {
    let p = xr_p;
    while p < len && p < MAX_SRC && (src[p] == ' ' || src[p] == 10) fuel 16777216 {
        p = p + 1;
    }
    xr_p = p;
    return p;
}

// A hex token into d (at most dn bytes): its bytes.
@span(d, dn) fn xr_rhex(d: u64, dn: u64) -> u64 {
    let p = xr_skip();
    let k = 0;
    while p < len && p < MAX_SRC - 1 && len - p >= 2 && k < dn && xr_hex(src[p]) < 16 fuel 16777216 {
        let q = p + 1;
        let hi = xr_hex(src[p]) & 15;
        let lo = xr_hex(src[q]) & 15;
        if k < dn {
            store8(d + k, (hi << 4) | lo);
        }
        p = q + 1;
        k = k + 1;
    }
    xr_p = p;
    return k;
}

@total fn xr_hb(b: u64) -> u64 {
    let d = (b >> 4) & 15;
    let e = b & 15;
    if d < 10 { put('0' + d); } else { put('a' + d - 10); }
    if e < 10 { put('0' + e); } else { put('a' + e - 10); }
    return 0;
}

@span(p, n) fn xr_phex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 6144 fuel 6144 {
        xr_hb(load8(p + i));
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    hd_init();                               // the handler's buffers (imp_fp_call's slot hashes)
    read_all();
    xr_p = 0;
    let it = 0;
    while xr_skip() < len && it < 64 fuel 64 {
        it = it + 1;
        let p = xr_p;
        if p >= len || p >= MAX_SRC || src[p] != 'Q' {
            exit(2);
        }
        xr_p = p + 1;
        if xr_rhex(bufaddr(xr_to), 20) != 20 || xr_rhex(bufaddr(xr_sn), 20) != 20 {
            exit(3);
        }
        let n = xr_rhex(bufaddr(xr_in), 256);
        let m = imp_fp_call(bufaddr(xr_to), bufaddr(xr_sn), bufaddr(xr_in), n, bufaddr(xr_out));
        put('F');
        put(' ');
        xr_phex(bufaddr(xr_to), 20);
        put(' ');
        xr_phex(bufaddr(xr_sn), 20);
        put(' ');
        put_num(n);
        put(' ');
        xr_phex(bufaddr(xr_in), n);
        put(' ');
        if m == 18446744073709551615 {
            put('N');
        } else {
            put_num(m);
            if m <= 8 {
                put(' ');
                xr_phex(bufaddr(xr_out), 128 * m);
            }
        }
        put(10);
    }
    flush();
    return 0;
}
