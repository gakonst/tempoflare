// mpt_mem's pool holds more than 256 MiB: 320 one-MiB values go into the
// incremental trie (mm_alloc exits 80 when the pool runs out, as it did at
// mainnet block 9,897,000 when the pool was 256 MiB). Prints
// "mm_pool mib=<pool MiB used>".

fn main() -> u64 {
    mm_init();
    let vl = 1048576;
    let v = mpt_block(vl, 1);
    let k = mpt_block(64, 1);
    let i = 0;
    while i < 320 fuel 1000 {
        store8(v, i & 255);
        store8(k, 1);
        store8(k + 1, i & 15);
        store8(k + 2, (i >> 4) & 15);
        store8(k + 3, (i >> 8) & 15);
        mm_put(k, 4, v, vl);
        i = i + 1;
    }
    if mm_pp < mm_pool {
        return 1;
    }
    let used = mm_pp - mm_pool;
    if used < 320 * vl {
        return 1;
    }
    mv_put('m'); mv_put('m'); mv_put('_'); mv_put('p'); mv_put('o'); mv_put('o'); mv_put('l');
    mv_put(' '); mv_put('m'); mv_put('i'); mv_put('b'); mv_put('=');
    mv_num(used >> 20);
    mv_put('\n');
    mv_flush();
    return 0;
}
