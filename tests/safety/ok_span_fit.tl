// Fit-guard sub-spans (tl0c/region.tl rg_fitspan_ok): a guard n > m - o
// that failed (or n <= m - o that held) computed m - o without a trap, so
// o + n <= m and p + o has n bytes when p has m: rlp_copy_from's shape.
// Runs: exit 42
const SPAN_MAX = 140737488355328;

@total @span(d, n, s, n) fn copy8(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel SPAN_MAX {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return n;
}

@total @span(p, n) fn sum8(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s;
}

@total @span(buf, cap, src, sn) fn copy_from(buf: u64, cap: u64, o: u64, src: u64, sn: u64, i: u64, n: u64) -> u64 {
    if o > cap || n > cap - o || i > sn || n > sn - i {
        return 0;
    }
    return copy8(buf + o, src + i, n);
}

@total @span(p, cap) fn sum_at(p: u64, cap: u64, o: u64, n: u64) -> u64 {
    if o <= cap {
        if n <= cap - o {
            return sum8(p + o, n);
        }
    }
    return 0;
}

var a: [u8; 16];
var b: [u8; 16];

fn main() -> u64 {
    store8(bufaddr(b) + 3, 40);
    store8(bufaddr(b) + 4, 2);
    copy_from(bufaddr(a), 16, 5, bufaddr(b), 16, 3, 2);
    return sum_at(bufaddr(a), 16, 5, 2);
}
