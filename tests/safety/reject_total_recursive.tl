// Past bug class: recursion in total code. A proof walk followed child
// links recursively, so a crafted proof with a cycle (or a very deep path)
// overflowed the stack instead of failing verification.
// Expected: tl0c: error 67 line 9 (a @total fn that is recursive)
const N = 64;
var child: [u64; N];

// The leaf below node.
@total fn leaf(node: u64) -> u64 { // <- error
    if node >= N {
        return node;
    }
    let c = child[node];
    if c == 0 {
        return node;
    }
    return leaf(c);
}

fn main() -> u64 {
    child[1] = 2;
    child[2] = 3;
    return leaf(1);
}
@legacy;
