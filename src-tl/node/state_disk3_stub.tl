// state_disk3_stub.tl: the rest of the symbol set the validator links from
// store/state.tl and node/state_full.tl, for STATE_FILES=disk3 (whose
// backend, node/state_disk3.tl, links neither). Each is what
// node/iface_state_stub.tl and node/state_store.tl answer: no write-set
// mirror (TL_PAR's persistent workers; the split mempool process reads
// the record table itself and its stream carries blocks only:
// node/state_disk3_rd.tl), no record hints, no slots overlay, no trie pool
// to keep out of forks, no eth_getProof history. docs/engine/disk3.md
// lists each as a follow-up.

@deterministic;

const SB_E_OPEN = 1;
const SB_E_FORMAT = 12;
const ST_BK_WARM = 11;
const ST_FIX = 0;

var st_fetch: u64;                 // 1: the state is a store's (node/val_rpc.tl sizes its workers by it)
var st_fork_rd: u64;               // 1: the split mempool process may fork (a v2 reader slot is reserved), 3 in it
var st_sn: u64;                    // records loaded (stats)
var st_fixp: u64;
var mm_pool: u64;
var sf_bl_n: u64;                  // the store's dump entries (stats)
var sf_bl_seal: u64;
var st_kempty: u64;                // keccak("")'s address (store/state.tl's; node/state_disk3.tl sets it)

@total @span(d, 32, s, 32) fn st_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

// The node input's F line: a datadir v2 store (a state-bloat dump has to be
// imported into one first: tl-datadir).
fn prestate_load_file(path: u64) -> u64 {
    if prestate_bloat_begin() != 0 {
        return 11;
    }
    return sb_store_load(path);
}

@total fn prestate_config(accounts: u64, slots: u64, codes: u64, code_bytes: u64, pool: u64) -> u64 { return 0; }
@total fn prestate_bloat_presize(bytes: u64) -> u64 { return 0; }
@total fn sf_file_size(path: u64) -> u64 { return 0; }

// The persistence hook of store/state.tl: no ST_BK_WARM here.
@total fn st_back(op: u64, x: u64, y: u64, z: u64) -> u64 { return 0; }

// No write-set mirror (node/iface_state_stub.tl's); ovl_dump and ovl_load
// are the build child's (node/state_disk3_kid.tl).
@total fn ovl_ws_apply(p: u64, n: u64) -> u64 { return IfRes.Invalid; }
@total fn ovl_mirror(base: u64, cap: u64, w: u64, a: u64, nw: u64) -> u64 { return 0; }
@total fn ovl_mirror_bad() -> u64 { return 1; }
@total fn ovl_mirror_init() -> u64 { return 0; }
@total fn ovl_mirror_commits(on: u64) -> u64 { return 0; }
@total fn ovl_mirror_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 { return 0; }
@total fn sf_ml_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 { return 0; }
@total fn state_dirty_drop() -> u64 { return 1; }
@total fn state_par_settle() -> u64 { return 1; }
@total fn state_pool_prefault() -> u64 { return 0; }
@total fn state_nojr(v: u64) -> u64 { return 0; }

// Fork hygiene (store/state.tl, store/mpt_mem.tl): no trie pool here
// (mm_fork_idle is node/state_disk3.tl's: the mempool process's reader slot).
@total fn state_fork_skip(on: u64) -> u64 { return 0; }
@total fn state_cow_own() -> u64 { return 0; }
@total fn st_nocow_set(on: u64) -> u64 { return 0; }
@total fn st_pop_arm() -> u64 { return 0; }
@total fn st_pop_step() -> u64 { return 0; }
@total fn st_q_turn() -> u64 { return 0; }
@total fn st_q_step(n: u64) -> u64 { return 0; }
@total fn st_x_on() -> u64 { return 0; }
@total fn st_x_fresh() -> u64 { return 0; }
@total fn st_x_count() -> u64 { return 0; }

// Record hints (TL_PAR replays): none, every read probes.
@total fn state_hint_find(addr20: u64, slot32: u64) -> u64 { return 0; }
@total fn state_hint_set(h: u64) -> u64 { return 0; }
@total fn state_hint_info(i: u64) -> u64 { return 0; }
