// Appended to the actual drivers/node_build.tl with only its main renamed.
// The proposal, execution, sealing and finalization code is not replaced.
fn main() -> u64 {
    let m = 0;
    while m < 32 fuel 32 {
        let want = m == 0 || m == 1 || m == 2 || m == 16 || m == 18;
        if imp_block_writeback(m & 1, (m >> 1) & 1, (m >> 2) & 1, (m >> 3) & 1, (m >> 4) & 1) != want {
            px_exit(91);
        }
        m = m + 1;
    }
    if imp_block_writeback(2, 0, 0, 0, 0) != 0 {
        px_exit(91);
    }
    // Context is a nonzero mask/generation, not a boolean. Import policy
    // ignores it; a builder excludes each current/pending/record combination.
    if imp_block_writeback(1, 0, 0, 0, 2) != 0 || imp_block_writeback(0, 0, 0, 0, 2) != 1 {
        px_exit(91);
    }
    let c = 0;
    while c < 8 fuel 8 {
        let rec = (c & 1) | (((c >> 1) & 1) * 9223372036854775808) | ((c >> 2) & 1);
        if imp_block_writeback(1, 0, 0, 0, rec) != (c == 0) {
            px_exit(91);
        }
        if imp_block_writeback(0, 1, 0, 0, rec) != 1 || imp_block_writeback(0, 0, 1, 0, rec) != 0 || imp_block_writeback(0, 0, 0, 1, rec) != 0 {
            px_exit(91);
        }
        c = c + 1;
    }
    vt_build_maxtx = nb_arg(10, 0);   // deterministic cut, never a deadline
    let r = bw_driver_main();
    put('W'); put('B');
    nb_kv('f', 'l', 'u', tp_n_flush);
    nb_kv('c', 'a', 'n', tct_wb_state());
    nb_kv('s', 'l', 'f', vt_n_self);
    nb_kv('f', 'b', 'k', vt_n_build_fallback);
    nb_kv('w', 'm', 'h', imp_wm_hands);
    nb_kv('p', 'x', 'b', imp_px_blocks);
    nb_kv('h', 'o', 't', imp_px_nhot);
    put('\n');
    flush();
    return r;
}
