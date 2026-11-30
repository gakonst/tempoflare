// Direct production ABI decoder regression: 163 assertions.
// Decoder-only coverage; no Rust or migration-state equivalence claim.
// Calls the unchanged production np_abi_ok, real descriptor parser and
// decoder. There is no replacement np_abi_ok/decoder or fake ABI length.
// Only input construction and assertions below are test-local.
var rb_p: u64;
var rb_failed: u64;
var rb_checks: u64;

fn rb_want(id: u64, got: u64, want: u64) -> u64 {
    rb_checks = rb_checks + 1;
    if got != want {
        rb_failed = rb_failed + 1;
        put_num(id); put(32); put_num(got); put(32); put_num(want); put(10);
    }
    return 0;
}

// A real 32-byte ABI word, with a u64 value in its last eight bytes.
fn rb_word(p: u64, value: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(p + i, 0);
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        store8(p + 24 + i, (value >> (8 * (7 - i))) & 255);
        i = i + 1;
    }
    return 0;
}

// nd_mmap supplies a real zero-filled buffer large enough for MAX+1.
// No read_all/MAX_SRC input cap and no EVM transaction are involved.
fn rb_array(count: u64) -> u64 {
    store8(rb_p, 0xa7); store8(rb_p + 1, 0x83);
    store8(rb_p + 2, 0xdc); store8(rb_p + 3, 0x99);
    rb_word(rb_p + 4, 32);
    rb_word(rb_p + 36, count);
    // Undo the gap-offset case and any one-word dirty-address case.
    rb_word(rb_p + 68, 0);
    return 68 + 32 * count;
}

fn rb_call(id: u64, n: u64, want: u64) -> u64 {
    let got = np_abi_ok(PA_TIP403, rb_p, n);
    rb_want(id, got, want);
    rb_want(id + 1, np_abi_bad, want == 0);
    return got;
}

// Expected ABI verdicts are assertions, not dispatch or state-transition proofs.
fn rb_suite(base: u64, fork: Fork) -> u64 {
    gas_tempo = fork;
    let strict = fork_at(fork, Fork.T11);

    // zero length; checks that successful calls reset bad/memory state.
    let n = rb_array(0);
    rb_call(base, n, 1);
    rb_want(base + 2, pa_mem, 0);

    // Last whole-token reservation below the limit (32 bytes remain).
    n = rb_array(524287);
    rb_call(base + 10, n, 1);
    rb_want(base + 12, pa_mem, 16777184);

    // FULL: 16777284 encoded bytes, but exactly 16777216 reserved bytes.
    n = rb_array(524288);
    rb_want(base + 20, n, 16777284);
    rb_want(base + 21, n > PA_MEMLIMIT, 1);
    rb_call(base + 22, n, 1);
    rb_want(base + 24, pa_mem, PA_MEMLIMIT);
    // Last legal byte of the last address is data, not address padding.
    let last = rb_p + 68 + 32 * 524287;
    store8(last + 31, 0x51);
    rb_call(base + 26, n, 1);
    rb_want(base + 28, pa_mem, PA_MEMLIMIT);
    // Dirty high padding at the last element proves strict validation
    // must reach the final word, rather than validating only a prefix.
    store8(last, 1);
    rb_call(base + 30, n, strict == 0);
    store8(last, 0); store8(last + 31, 0);

    // MAX+1 includes ALL its bytes: reject on reserve, not short input.
    n = rb_array(524289);
    rb_want(base + 40, n, 16777316);
    rb_call(base + 42, n, 0);
    rb_want(base + 44, pa_mem, 0);

    // Dirty address at a small length: lax T9 accepts, T11/T12 reject.
    n = rb_array(1); store8(rb_p + 68, 1);
    rb_call(base + 50, n, strict == 0);
    store8(rb_p + 68, 0);

    // Strict canonical offset vs pre-T11 gap/alias tolerance.
    n = rb_array(0); rb_word(rb_p + 4, 64);
    rb_call(base + 60, 100, strict == 0);
    n = rb_array(0); rb_word(rb_p + 4, 0);
    rb_call(base + 62, 36, strict == 0);
    n = rb_array(0); rb_word(rb_p + 4, 33);
    rb_call(base + 64, 69, strict == 0);

    // Missing head/length and one byte short of an element.
    n = rb_array(0); rb_call(base + 70, 4, 0);
    rb_call(base + 72, 35, 0);
    rb_call(base + 74, 36, 0);
    rb_call(base + 76, 67, 0);
    n = rb_array(1); rb_call(base + 78, n - 1, 0);

    // Overflowing low-u64 offsets/lengths and nonzero upper 24 bytes.
    n = rb_array(0); rb_word(rb_p + 4, 18446744073709551615);
    rb_call(base + 80, n, 0);
    n = rb_array(0); store8(rb_p + 4, 1);
    rb_call(base + 82, n, 0);
    n = rb_array(0); rb_word(rb_p + 36, 18446744073709551615);
    rb_call(base + 84, n, 0);
    n = rb_array(0); store8(rb_p + 36, 1);
    rb_call(base + 86, n, 0);

    // ABI verdict differs from dispatch status: <4 bytes is not rejected
    // here; selector/fork handling belongs to the production caller.
    n = rb_array(0); rb_call(base + 90, 3, 1);
    rb_call(base + 92, n, 1);
    rb_want(base + 94, pa_mem, 0);
    return 0;
}

fn main() -> u64 {
    rb_p = nd_mmap(16777408);
    pa_init();
    rb_want(1, pa_err, 0);
    let desc = np_abi_desc(PA_TIP403, 0xa783dc99);
    rb_want(2, desc != 0, 1);
    if desc == 0 || pa_err != 0 { flush(); return 1; }
    rb_want(3, pa_code[desc], PaTy.Tup);
    rb_want(4, pa_code[desc + 1], 1);
    rb_want(5, pa_code[desc + 2], PaTy.Darr);
    rb_want(6, pa_code[desc + 3], PaTy.Addr);
    rb_want(7, pa_size[desc + 3], 32);
    rb_want(8, PA_MEMLIMIT, 16777216);
    if rb_failed != 0 { flush(); return 1; }
    rb_suite(1000, Fork.T9);
    rb_suite(2000, Fork.T11);
    rb_suite(3000, Fork.T12);
    // A pre-activation unknown selector path is NOT a valid ABI proof.
    gas_tempo = Fork.T8;
    let n = rb_array(0);
    rb_call(4000, 4, 1);
    put_num(rb_checks); put(32); put_num(rb_failed); put(10);
    flush();
    return rb_failed != 0;
}

// Raw-buffer test setup and assertion counters are not production proofs.
// Keep the production decoder annotations unchanged.
@legacy;
