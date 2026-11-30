// sb_store_load for builds without node/store_load.tl: the node input's F
// line of a file that is no state-bloat dump (node/state_full.tl
// prestate_load_file) fails with SbErr.Format.
@deterministic;

fn sb_store_load(path: u64) -> u64 {
    if path == 0 {
        return SbErr.Format;
    }
    return SbErr.Format;
}
