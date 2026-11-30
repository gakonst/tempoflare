// expect: exit 42
// mfence(), pause() and rdtsc() are inline instructions (docs/ARCHITECTURE.md,
// tl0): mfence and pause return 0 and stand as statements; rdtsc (lfence;
// rdtsc) never runs backwards on one core and keeps locals, arguments and
// the high half of its value (rdx) apart.
fn spin(k: u64) -> u64 {
    let i = 0;
    while i < k fuel 1000 {
        pause();
        i = i + 1;
    }
    return i;
}
fn three(a: u64, b: u64, c: u64) -> u64 {
    if b < a { return 0; }
    return c;
}
fn main() -> u64 {
    let x = 7;
    let y = 9;
    mfence();
    pause();
    if mfence() != 0 { return 1; }
    if pause() != 0 { return 2; }
    let t0 = rdtsc();
    if spin(100) != 100 { return 3; }
    let t1 = rdtsc();
    if t0 == 0 || t1 < t0 { return 4; }
    // rdtsc as a later argument: the earlier ones are pushed, not in rdx
    let t2 = three(t1, rdtsc(), 5);
    if t2 != 5 { return 5; }
    let d = wsub(rdtsc(), t1);
    if d > 1000000000000 { return 6; }
    if (rdtsc() >> 32) == 0 && t1 > 4294967295 { return 7; }
    return x * 3 + y + 12 + three(0, 1, 0);
}
@legacy;
