// Past bug class (b): allocation in the run phase. The consensus engine
// kept every invalid proposal it was sent, allocating per message, so a
// peer spamming bad proposals grew the node's memory without limit.
// Expected: tl0c: error 61 line 9 (arena_alloc reachable from @run on_proposal)
var inv_head: u64;
var inv_n: u64;

fn cache_invalid(id: u64) -> u64 {
    let node = arena_alloc(16); // <- error
    store64(node, id);
    store64(node + 8, inv_head);
    inv_head = node;
    inv_n = inv_n + 1;
    return inv_n;
}

@run fn on_proposal(id: u64, valid: u64) -> u64 {
    if valid == 0 {
        return cache_invalid(id);
    }
    return 0;
}

fn main() -> u64 {
    let i = 0;
    while i < 300 fuel 300 {
        on_proposal(i, i % 3);
        i = i + 1;
    }
    return inv_n % 256;
}
@legacy;
