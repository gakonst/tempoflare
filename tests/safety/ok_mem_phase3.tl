// tl0c/mem.tl's phase 3 rules (tlc mem0), default-on, each a shape the
// node's builds use: a fork whose parent returns ("if pid != 0 { ...;
// return ...; }") leaves the rest of the block to the child, its own
// process (spawn: drivers/node_follow.tl par_fork); a local with several
// assignments holds one of their values, so a mapping it sizes counts at
// the largest of their forms (ring_size: node/rpc_trace_state.tl
// trs_init's mx); a mapping unmapped in its own block before anything can
// leave it is live once at a time, so it counts once, not per call
// (scratch: node/state_full.tl prestate_bloat_file). Every call is in a
// loop of a million trips, so without the rules the bound is far past the
// budget: @mem_budget(1 GiB) holds. Runs: exit 0.
const PG = 1048576;
var ring: u64;
var ring_n: u64;
var cap: u64;
var forks: u64;
var ws: [u8; 16];
@trusted("munmap(2) of the n bytes at p that the caller mapped") fn unmap(p: u64, n: u64) -> u64 {
    return syscall6(11, p, n, 0, 0, 0, 0);
}
@trusted("mmap(2) of n bytes: halts when it fails") fn map(n: u64) -> u64 {
    return mmap(n);
}
fn spawn(k: u64) -> u64 {
    if forks >= 1 || k != 0 {
        return 0;
    }
    forks = forks + 1;
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid != 0 {
        return 0;
    }
    // the child: its own process
    let b = map(64 * PG);
    store64(b, 1);
    exit(0);
    return 0;
}
fn ring_size() -> u64 {
    let mx = 8 * PG;
    if cap < PG {
        mx = 4 * cap;
    }
    return mx;
}
fn ring_init() -> u64 {
    if ring == 0 {
        ring_n = ring_size();
        ring = map(ring_n);
    }
    return 0;
}
fn scratch(k: u64) -> u64 {
    let b = map(4 * PG);
    let i = 0;
    while i < 4 fuel 4 {
        if i == k {
            break;
        }
        store64(b + 8 * i, k);
        i = i + 1;
    }
    unmap(b, 4 * PG);
    return 0;
}
@mem_budget(1073741824) fn main() -> u64 {
    cap = 2 * PG;
    let k = 0;
    while k < 1000000 fuel 1000000 {
        ring_init();
        scratch(k & 3);
        spawn(k);
        k = k + 1;
    }
    syscall6(61, wsub(0, 1), bufaddr(ws), 0, 0, 0, 0);
    return 0;
}
@legacy;
