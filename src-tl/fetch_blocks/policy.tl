// Checked decision kernels. No JSON, syscall, emission, pointer tables or
// hidden trusted forwarders: key references are offsets into the actual
// caller-owned text arena. The legacy adapter supplies only storage/provenance.

// Exact or ASCII-folded equality of two NUL-terminated arena strings. Bounds
// are checked for every byte; strings never cross the supplied used extent.
@span(arena, used) @pre(used <= FB_HEAP)
fn fbp_equal(arena: u64, used: u64, a: u64, b: u64, fold: u64) -> u64 {
    if a >= used || b >= used { return 0; }
    let i = 0;
    while i < FBB_CAP && i < used fuel FBB_CAP {
        let ai = a + i; let bi = b + i;
        if ai >= used || bi >= used { return 0; }
        let x = load8(arena + ai); let y = load8(arena + bi);
        if fold != 0 {
            if x >= 'A' && x <= 'Z' { x = x + 32; }
            if y >= 'A' && y <= 'Z' { y = y + 32; }
        }
        if x != y { return 0; }
        if x == 0 { return 1; }
        i = i + 1;
    }
    return 0;
}

// First-seen exact-key account selection and case-folded created-account
// exclusion share this insertion-order scan, never numeric-normalized keys.
@span(arena, used, keys, cap * 8) @pre(used <= FB_HEAP && cap <= FB_ENTRIES)
fn fbp_find(arena: u64, used: u64, keys: u64, cap: u64, count: u64, key: u64, fold: u64) -> u64 {
    if count > cap { return U64_ALL; }
    let i = 0;
    while i < count && i < cap fuel FB_ENTRIES {
        let at = load64(keys + i * 8);
        if fbp_equal(arena, used, at, key, fold) { return i; }
        i = i + 1;
    }
    return U64_ALL;
}

// First exact slot key wins PER owner, preserving first appearance. A padded
// spelling is not a key: 0x01 and 0x1 remain distinct entries and in order.
@span(arena, used, owners, cap * 8, keys, cap * 8) @pre(used <= FB_HEAP && cap <= FB_ENTRIES)
fn fbp_find_slot(arena: u64, used: u64, owners: u64, keys: u64, cap: u64, count: u64, owner: u64, key: u64) -> u64 {
    if count > cap { return U64_ALL; }
    let i = 0;
    while i < count && i < cap fuel FB_ENTRIES {
        if load64(owners + i * 8) == owner {
            if fbp_equal(arena, used, load64(keys + i * 8), key, 0) { return i; }
        }
        i = i + 1;
    }
    return U64_ALL;
}

// Numeric stable insertion sort for reply IDs, moving node IDs in lockstep.
// Duplicate IDs fail closed; rejection may mutate scratch but is never emitted.
@span(ids, cap * 8, order, cap * 8) @pre(cap <= FB_ITEMS)
fn fbp_insert(ids: u64, order: u64, cap: u64, count: u64, id: u64, node: u64) -> u64 {
    if count >= cap { return 1; }
    let k = count;
    while k > 0 && k < cap fuel FB_ITEMS {
        let previous = k - 1;
        if previous >= cap { return 1; }
        let prior = load64(ids + previous * 8);
        if prior == id { return 1; }
        if prior < id { break; }
        store64(ids + k * 8, prior);
        store64(order + k * 8, load64(order + previous * 8));
        k = k - 1;
    }
    if k >= cap { return 1; }
    store64(ids + k * 8, id); store64(order + k * 8, node); return 0;
}

// Construct ALL RPC call decisions for one REQ-block batch: (global ID,
// height, method-kind) rows. IO formatting only maps kinds to literal JSON.
// lo is the global block index, not a batch-relative request counter.
@span(out, cap * 24) @pre(cap <= FB_ITEMS)
fn fbp_plan(out: u64, cap: u64, first: u64, lo: u64, blocks: u64, stride: u64, k: u64) -> u64 {
    if k < 2 || k > 4 || k == 3 { return U64_ALL; }
    if blocks > cap / k { return U64_ALL; }
    if lo > 9223372036854775807 || blocks > 9223372036854775807 - lo { return U64_ALL; }
    let b = 0; let n = 0;
    while b < blocks && b < FB_ITEMS fuel FB_ITEMS {
        let index = lo + b;
        let height = fbb_height(first, index, stride);
        if height == U64_ALL { return U64_ALL; }
        if index > (9223372036854775807 - (k - 1)) / k { return U64_ALL; }
        let method = 0;
        while method < k && method < 4 fuel 4 {
            if n >= cap { return U64_ALL; }
            let row = out + n * 24;
            store64(row, wadd(wmul(index, k), method));
            store64(row + 8, height); store64(row + 16, method);
            n = n + 1; method = method + 1;
        }
        b = b + 1;
    }
    return n;
}
