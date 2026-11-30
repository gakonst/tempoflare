@legacy;
// Appended to the actual follower driver after renaming only its main.
// No crypto/state/executor implementation or driver hook is replaced.
const RR_CASES = 71678;
var rr_expected: [u8; RR_CASES];
var rr_mode: [u8; 1];
var rr_bytes: [u8; 4];
var rr_checks: u64;
var rr_failed: u64;
var rr_index: u64;

fn rr_ck(got: u64, want: u64) -> u64 {
    rr_checks = rr_checks + 1;
    if got != want {
        rr_failed = rr_failed + 1;
        if rr_failed <= 16 {
            put('F'); put(' '); put_num(rr_checks);
            put(' '); put_num(got); put(' '); put_num(want); put('\n');
        }
    }
    return 0;
}

fn rr_call(start: u64, scan: u64, n: u64, eof: u64, want: u64) -> u64 {
    ip = start;
    fol_scan = scan;
    in_len = n;
    fol_eof = eof;
    rr_ck(rh_line_ready(), want);
    rr_ck(ip, start);
    rr_ck(fol_scan, scan);
    rr_ck(in_len, n);
    rr_ck(fol_eof, eof);
    return 0;
}

fn rr_char(digit: u64) -> u64 {
    if digit == 0 { return ' '; }
    if digit == 1 { return 13; }
    if digit == 2 { return 10; }
    if digit == 3 { return 'x'; }
    return 0;
}

fn rr_short() -> u64 {
    let n = 0;
    let words = 1;
    while n <= 4 fuel 5 {
        let word = 0;
        while word < words fuel 625 {
            let digits = word;
            let i = 0;
            while i < n fuel 4 {
                rr_bytes[i] = rr_char(digits % 5);
                inb[i] = rr_bytes[i];
                digits = digits / 5;
                i = i + 1;
            }
            let a = 0;
            while a < n + 3 fuel 7 {
                let start = a;
                if a == n + 2 { start = 18446744073709551615; }
                let b = 0;
                while b < n + 3 fuel 7 {
                    let scan = b;
                    if b == n + 2 { scan = 18446744073709551615; }
                    let eof = 0;
                    while eof < 2 fuel 2 {
                        rr_call(start, scan, n, eof, rr_expected[rr_index]);
                        rr_index = rr_index + 1;
                        i = 0;
                        while i < n fuel 4 {
                            rr_ck(inb[i], rr_bytes[i]);
                            i = i + 1;
                        }
                        eof = eof + 1;
                    }
                    b = b + 1;
                }
                a = a + 1;
            }
            word = word + 1;
        }
        words = words * 5;
        n = n + 1;
    }
    return 0;
}

fn rr_edges() -> u64 {
    inb[0] = 'x'; inb[1] = 9;
    rr_call(0, 0, 2, 0, 0);
    inb[1] = 10;
    rr_call(0, 0, 2, 0, 1);
    rr_call(1, 0, 2, 0, 0); // a consumed/blank LF is not a fresh line
    inb[IN_CAP - 2] = 'x';
    inb[IN_CAP - 1] = 10;
    rr_call(IN_CAP - 2, 0, IN_CAP, 0, 1);
    rr_call(IN_CAP - 1, 0, IN_CAP, 0, 0);
    rr_call(IN_CAP - 2, IN_CAP - 1, IN_CAP, 0, 1);
    rr_call(IN_CAP - 2, IN_CAP, IN_CAP, 0, 0);
    rr_ck(inb[IN_CAP - 2], 'x'); rr_ck(inb[IN_CAP - 1], 10);
    inb[IN_CAP - 1] = 'x';
    rr_call(IN_CAP - 1, 0, IN_CAP, 0, 0);
    rr_call(18446744073709551615, 0, IN_CAP, 0, 0);
    rr_call(0, 18446744073709551615, IN_CAP, 0, 0);
    rr_call(18446744073709551615, 18446744073709551615, 0, 0, 0);
    rr_ck(inb[IN_CAP - 2], 'x'); rr_ck(inb[IN_CAP - 1], 'x');
    return 0;
}

fn main() -> u64 {
    if read(0, rr_mode, 0, 1) != 1 { return 97; }
    if rr_mode[0] != 'T' {
        in_len = IN_CAP + 1;
        if rr_mode[0] == 'M' || rr_mode[0] == 'F' {
            in_len = 18446744073709551615;
        }
        if rr_mode[0] == 'E' || rr_mode[0] == 'F' {
            rr_call(18446744073709551615, 18446744073709551615, in_len, 1, 1);
            put('r'); put('p'); put('c'); put('_'); put('l'); put('i'); put('n'); put('e');
            put('_'); put('r'); put('e'); put('a'); put('d'); put('y'); put(' ');
            put('e'); put('o'); put('f'); put(' '); put_num(rr_failed); put('\n'); flush();
            return rr_failed != 0;
        }
        if rr_mode[0] != 'C' && rr_mode[0] != 'M' { return 98; }
        rh_line_ready();
        return 99; // the invalid length must have exited 5
    }
    let n = 0;
    while n < RR_CASES fuel RR_CASES {
        let k = read(0, rr_expected, n, RR_CASES - n);
        if k == 0 || k > RR_CASES - n { return 96; }
        n = n + k;
    }
    if read(0, rr_mode, 0, 1) != 0 { return 95; }
    rr_short();
    rr_ck(rr_index, RR_CASES);
    rr_edges();
    put('r'); put('p'); put('c'); put('_'); put('l'); put('i'); put('n'); put('e');
    put('_'); put('r'); put('e'); put('a'); put('d'); put('y'); put(' ');
    put_num(rr_index); put(' '); put_num(rr_checks); put(' '); put_num(rr_failed); put('\n');
    flush();
    return rr_failed != 0;
}
