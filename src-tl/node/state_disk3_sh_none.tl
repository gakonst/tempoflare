// state_disk3_sh_none.tl: node/state_disk3_sh.tl's entries in the node
// builds (node/sources.sh STATE_FILES=disk3 without D3_SHADOW=1). The
// shadow measurement forks a child per shadowed block from the run loop,
// a fork whose count has no bound in the validator's process tree, so the
// node builds leave it out: nothing reads TL_D3_SHADOW and nothing forks
// for it. D3_SHADOW=1 links the measurement (docs/engine/disk3.md section
// 15); the refck drivers' lists link it too.

@deterministic;

// At the store's open (node/state_disk3.tl sb_store_load)
fn d3sh_open() -> u64 {
    return 0;
}

// The block's open (bk_state_begin_block)
fn d3sh_begin(number: BlockNum) -> u64 {
    return 0;
}

// The block's end (a root, a seal or a deferral)
fn d3sh_end() -> u64 {
    return 0;
}
