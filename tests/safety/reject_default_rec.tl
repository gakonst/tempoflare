// Past bug (#133, fix(tlc): deep nesting is an error, not a call-depth
// trap): tlc's checker walked + - * / trees by plain recursion, so a deeply
// nested expression reached the call-depth guard and trapped. With checks
// on by default (tl0c/checked.tl) and no attributes at all, the recursive
// walk is rejected because nothing bounds its depth.
// Expected: tl0c: error 67 line 9 (walk is recursive without @rec)
var kid: [u64; 256];

fn walk(e: u64) -> u64 {
    if e == 0 || e >= 256 {
        return 0;
    }
    let d = walk(kid[e]);
    if d < 1000 {
        return d + 1;
    }
    return d;
}

fn main() -> u64 {
    return walk(1);
}
