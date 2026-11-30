// Divergence D1 (lean/README.md): calldepth() inside an inlined body reads
// the caller's depth. small() is inlined into main; big() is too large to
// inline. The Lean semantics, like every real call, gives small() = 2 and
// big() = 2, so main returns 2 * 16 + 2 = 34; tl0c's ELF exits with 18
// (small() = 1).
//
//   cd lean && .lake/build/bin/tl0lean run examples/d1_calldepth_inline.tl
//   (cat examples/d1_calldepth_inline.tl; printf '\n\034') | ../seed/tlc build0 > /tmp/d1 && chmod +x /tmp/d1 && /tmp/d1; echo $?
@legacy;
fn small() -> u64 { return calldepth(); }
fn big() -> u64 {
    let a = 1; let b = 2; let c = 3; let d = 4; let e = 5; let f = 6; let g = 7; let h = 8;
    let i = 9; let j = 10; let k = 11; let l = 12; let m = 13; let n = 14; let o = 15; let p = 16;
    let q = a + b + c + d + e + f + g + h + i + j + k + l + m + n + o + p;
    let r = q + a + b + c + d + e + f + g + h + i + j + k + l + m + n + o + p;
    return calldepth() + 0 * r;
}
fn main() -> u64 { return small() * 16 + big(); }
