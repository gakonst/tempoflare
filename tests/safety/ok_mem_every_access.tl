// tl0c emits every load and store it is given (docs/ARCHITECTURE.md, tl0:
// "Every load and store"). The instruction counts tlc build0 insns prints
// for these functions pin it: spin's loop body re-reads its word on every
// iteration (6 instructions per trip: the load, its compare and jump, the
// counter's add, compare and jump), and two and gtwo emit both stores to
// one word and the load between them. A count that drops in spin or two
// means a pass merged or dropped a raw access: that breaks the guarantee
// shared-memory code (src-tl/xe) relies on, rather than a golden to
// refreeze. gtwo's globals are private to the process: a pass that drops
// redundant global accesses may lower its count. tests/tl0/mem_every_access.tl
// checks the raw case across two processes.
// Runs: exit 0.
var g: u64;
var w: [u64; 4];
var wb: [u8; 32];

@span(p, 16) fn spin(p: u64) -> u64 {
    let n = 0;
    while n < 1000 && load64(p) == 0 fuel 1000 {
        n = n + 1;
    }
    return n;
}

@span(p, 16) fn two(p: u64) -> u64 {
    store64(p, 1);
    store64(p, 2);
    store64(p + 8, load64(p));
    store64(p + 8, load64(p));
    return 0;
}

fn gtwo() -> u64 {
    g = 1;
    g = 2;
    w[1] = 3;
    w[1] = 4;
    let k = 0;
    while k < 100 && g == 0 fuel 100 {
        k = k + 1;
    }
    return k;
}

fn main() -> u64 {
    store64(bufaddr(wb), 1);
    two(bufaddr(wb));
    return wadd(gtwo(), spin(bufaddr(wb)));
}
