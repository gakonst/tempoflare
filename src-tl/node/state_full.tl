// Full node state from genesis (stateful node; validator and devnet
// follower path): the state_* hooks of node/iface.tl kept across blocks,
// with no A/S prestate or W witness lines after genesis. The tables,
// journal and incremental state root are tl-store's state.tl (st_*: hashed
// account / slot / code tables, one undo journal per block, mpt_mem tries
// updated from dirty records); this file adds what the node needs on top:
//
//   genesis   prestate_account / prestate_slot lines before the first block
//             (the genesis alloc of node/genesis.sh, block 0's A/S lines)
//             load the state with st_load_*; the next prestate_reset (the
//             B line of block 1) seals it. Later A/S lines and every W line
//             are ignored: the state is the node's own. state.tl's
//             bk_state_begin_block compares the parent root the import passes
//             (the parent header's state root) with the current root, so
//             block 1 checks the genesis root and every block checks that
//             its parent was applied exactly.
//   exists    bk_state_exists / bk_state_has_storage (EIP-161, EIP-7610) over the
//             account table and the account's slot list.
//   overlays  candidate blocks for the voter, on different parents, that
//             can be executed, kept and discarded without touching the
//             committed state:
//               ovl_head(d32)      digest of the committed head (genesis)
//               ovl_open(d32)      position the state at parent d32 (the
//                                  committed head or a sealed overlay);
//                                  then bk_state_begin_block / exec / state_root
//               ovl_seal(d32)      keep the open block as overlay d32
//               ovl_drop(d32)      discard overlay d32 and its descendants;
//                                  ovl_drop(0) discards the open block
//               ovl_commit(d32)    make overlay d32 (and its ancestors) the
//                                  committed state; forks of it are dropped,
//                                  its descendants stay, and the records of
//                                  the overlays left move to the front of
//                                  the pool (sf_compact), so a validator
//                                  that always holds some never runs out
//               ovl_home()         drop the open block and position the
//                                  state at the committed head (readers of
//                                  the committed state between candidates)
//               ovl_home_lazy()    ovl_home, the positioning left to the
//                                  next ovl_* call or to the first reader
//                                  of the head (the lazy head, below)
//               ovl_has(d32)       1 when overlay d32 is kept
//               ovl_nth(i)         the digest of overlay slot i (0: free),
//                                  i < ovl_max()
//               ovl_on()           1 (the other state files' stubs: 0)
//             A sealed overlay holds, per account / slot record its block
//             changed, the value before and after (from the block's journal,
//             first record = before). The state is always positioned on one
//             path from the committed head: switching to another candidate
//             writes the before values back down to the common ancestor and
//             the after values up the new branch, marking each record dirty,
//             so state_root follows (tries are canonical: the root depends
//             only on the current values). Cost is proportional to the
//             records the switched blocks touched, not to the state size.
//   history  the committed blocks' records (value before and after, as an
//             overlay holds them) for the last blocks, in a ring, so the
//             state can be positioned at an older block and back
//             (sfh_goto / sfh_home: node/rpc_proof_full.tl's eth_getProof at
//             an older block). bk_state_commit files the journal's records
//             under the block (the first of a stack of blocks to the last),
//             ovl_commit each committed overlay's. A block whose records
//             the ring overwrote, or whose chain down to the target has a
//             gap, cannot be positioned at (sfh_goto answers 1).
// Build note: tl-store's state.tl is linked with its bk_state_begin_block
// renamed st_begin_one and its bk_state_commit st_commit_one (sources.sh
// stages the copy), since this file's bk_state_begin_block stacks blocks and
// its bk_state_commit files the history. sources.sh also generates
// sf_exec_full(), which sets tl-exec's na_full_state when the exec seam
// has it (the EIP-2935 write is skipped for a code-less history contract
// only on a full state).
// Memory mode only: ovl_seal ends the block with bk_state_commit.
// Build (sources.sh STATE_FILES): store mpt_mem.tl, state.tl, then this
// file.

@deterministic;

const SF_NONE = 18446744073709551615;
const SF_OV_MAX = 1024;
const SF_REC = 240;           // kind, rec, before (nonce, exists, balance 32, code hash 32, commitment 32), after (same)
const SF_SIDE = 112;          // one side of a record
// record pool bytes (mmap, touched as used); 64 MiB in wasm's static
// memory, and the capture sets 512Ki cells (2 * store/state.tl's
// ST_J_CAP there): tl0c/parse.tl TL_WASM
const SF_POOL = 4294967296 - TL_WASM * (4294967296 - 67108864);
const SF_SET = 8388608 - TL_WASM * (8388608 - 524288);       // capture set cells (>= 2 * journal cap)
const SF_SET_B = 8 * SF_SET;  // bytes of one capture set buffer
const SF_SETS = 2;            // buffers (sf_set_epoch takes them in turn)
const SF_SET2 = SF_SETS * SF_SET;  // cells of each capture set mapping
const SF_SET2_B = 8 * SF_SET2;  // its bytes
const SF_RECS = SF_POOL / SF_REC;  // the records the pool holds
const SF_ITER = 1099511627776; // 2^40: the bound of loops over a file or a write set

var sf_ready: u64;
var sf_gen: u64;              // 1 until the genesis alloc is sealed
var sf_gen_n: u64;            // accounts loaded from it
var sf_tb: [u8; 256];         // scratch: keys, a root, the clock
@range(140737488355328) var sf_pool: u64;
var sf_pn: u64;               // records used
var sf_ov_live: [u8; SF_OV_MAX];
var sf_ov_par: [u64; SF_OV_MAX];
var sf_ov_rs: [u64; SF_OV_MAX];
var sf_ov_rn: [u64; SF_OV_MAX];
var sf_ov_dg: [u8; 32768];    // 32 per overlay (SF_OV_MAX)
@range(SF_OV_MAX - 1) var sf_path: [u64; SF_OV_MAX];
@range(SF_OV_MAX) var sf_depth: u64;
@range(SF_OV_MAX - 1) var sf_tp: [u64; SF_OV_MAX];
var sf_open: u64;
var sf_open_par: u64;
var sf_hb: [u8; 32];          // the committed head's digest
var sf_set_key: u64;          // capture set: record pointers
var sf_set_ep: u64;           // capture set: epoch of each cell
// The capture set is two buffers of SF_SET cells, the second at cell
// SF_SET of each mapping, taken in turn by each new epoch (sf_set_epoch):
// the one before the current epoch's stays whole, so the lazy head's
// readers can test the records of the overlays the last two ovl_seal calls
// made (sf_lz_clean: a block sealed on one sealed just before).
var sf_set_b: u64;            // the current buffer
var sf_set_c: u64;            // and its first cell (SF_SET * sf_set_b)
var sf_sb_ep: [u64; SF_SETS]; // a buffer's newest epoch
var sf_sb_m: [u64; SF_SETS];  // its cells - 1 then (sf_set_m)
var sf_sb_ov: [u64; SF_SETS]; // the overlay whose ovl_seal filled it then (SF_NONE: none)
var sf_ov_ep: [u64; SF_OV_MAX]; // an overlay's capture-set epoch (its ovl_seal's)
var sf_epoch: u64;
unitless sf_epoch "the capture set's generation counter, each cell stamped with it; not a consensus epoch";
var sf_applied: u64;          // records written by switches (stats)
var sf_cm: [u64; SF_OV_MAX];  // sf_compact's marks
var sf_cgen: u64;
var sf_blk_first: BlockNum;        // number of the first block of the open stack
var sf_ov_num: [BlockNum; SF_OV_MAX];   // an overlay's block number
var sf_ov_first: [BlockNum; SF_OV_MAX]; // and the first block its records cover
// Where the tries are (sf_tpos): a block's state_root leaves them holding
// the tables' values exactly (no dirty record), and ovl_seal keeps that
// position as the overlay's slot + 2 (1: the committed head, once
// ovl_commit made that overlay the head; 0: unknown), with st_tgen
// (store/state.tl: bumped whenever a trie changes). Positioning writes
// records back and forth (vt_rewind's ovl_home, then node_finalized's
// ovl_commit), marking each dirty; when the state is positioned at sf_tpos
// again with no trie change since, every table record holds the value its
// trie leaf has, so sf_tclean drops the marks and keeps the root instead
// of inserting and hashing each record again (the next block's parent root
// check, bk_state_begin_block, then costs nothing).
var sf_tpos: u64;
var sf_tgen: u64;
var sf_n_tclean: u64;         // positionings that kept the root (stats)
// The lazy head (ovl_home_lazy, the voter's rewind after a block this node
// built and sealed: node/voter.tl vt_rewind_lazy): the state is the
// committed head's, but the tables are left where they are, at the sealed
// overlays on sf_path, instead of writing every record of those blocks
// back to its value before. The next positioning starts from there
// (sf_position writes only the difference), so the proposal or the
// finalization on the block just sealed writes none of its records again.
// sf_lazy (and bk_home_due, which node/state_api.tl's readers test) says
// the head is due: ovl_settle positions the state at it before anything
// reads it outside a block: an account or slot read (bk_state_home_a /
// bk_state_home_s, which skip it when the key is not among the records of
// the overlays above the head, sf_lz_clean), a block begun on the head
// (bk_state_begin_block), the history (sfh_goto) and the head's roots and
// tries (node/rpc_proof_full.tl pf_ready). ovl_open, ovl_home and
// ovl_commit position eagerly and end it. tests/refck_state.tl reads the
// head lazily after every step (its canary 8: a reader that never settles;
// 9: one that tests only the top of two lazy overlays).
var sf_lazy: u64;
// sf_lazy for node/state_api.tl's readers (every backend declares it; only
// this one sets it)
var bk_home_due: u64;
unitless bk_home_due "a 0/1 switch: the head's state is lazy, not a count";
var sf_n_lazy: u64;           // lazy homes that left records applied (stats)
var sf_n_settle: u64;         // of the reads while lazy, those that positioned the head
var sf_n_lzskip: u64;         // and those whose key no lazy record holds

// Record i of the pool; past SF_POOL halts (92) like the filing that fills it.
@halts("unreviewed") @span(return, SF_REC) fn sf_rec(i: u64) -> u64 {
    if sf_pool == 0 || i >= SF_POOL / SF_REC {
        exit(92);
        return bufaddr(sfh_zrec);
    }
    return sf_pool + SF_REC * i;
}

@once fn sf_init() -> u64 {
    if sf_ready == 1 {
        return 0;
    }
    st_init();
    // state.tl's tables and slabs and the trie pool, for the node's pool
    // log (node/hex.tl nd_pool_note; node/val_glue.tl prints them)
    nd_pool_note(mm_pool, mm_cap, ND_P_MM_POOL);
    nd_pool_note(st_atab, 8 * st_acap, ND_P_ST_ATAB);
    nd_pool_note(st_aslab, st_abytes, ND_P_ST_ASLAB);
    nd_pool_note(st_stab, 8 * st_scap, ND_P_ST_STAB);
    nd_pool_note(st_sslab, st_sbytes, ND_P_ST_SSLAB);
    nd_pool_note(st_ctab, 8 * st_ccap, ND_P_ST_CTAB);
    nd_pool_note(st_cslab, st_cebytes, ND_P_ST_CSLAB);
    nd_pool_note(st_cbytes, st_cblim, ND_P_ST_CBYTES);
    // TL_FULL_R3=1: roots through r3 (store/state_r3.tl), which only this
    // process can take, so no build child (node/propose.tl pr_fork)
    if_root_here = sr3_cfg();
    sf_pool = nd_mmap(SF_POOL);
    nd_pool_note(sf_pool, SF_POOL, ND_P_SF_POOL);
    sf_set_key = nd_mmap(SF_SET2_B);
    nd_pool_note(sf_set_key, SF_SET2_B, ND_P_SF_SET_KEY);
    sf_set_ep = nd_mmap(SF_SET2_B);
    nd_pool_note(sf_set_ep, SF_SET2_B, ND_P_SF_SET_EP);
    sf_sb_ov[0] = SF_NONE;
    sf_sb_ov[1] = SF_NONE;
    // only the committer's bk_state_commit and ovl_seal touch the capture
    // set: the TL_PAR workers' forks leave it out, so its pages stay
    // writable (no copy-on-write fault per random cell)
    mm_fork_add(sf_set_key, SF_SET2_B);
    mm_fork_add(sf_set_ep, SF_SET2_B);
    sf_gen = 1;
    sf_ready = 1;
    return 0;
}

// ---- genesis (and the prestate hooks the import drivers call) ----

fn prestate_reset() -> u64 {
    sf_init();
    if st_in_block == 1 && sf_open == 0 {
        // a block the driver neither committed nor aborted (an unavailable
        // seam after bk_state_begin_block): drop it so the next can open
        bk_state_abort();
    }
    if sf_gen == 1 && sf_gen_n > 0 {
        let t0 = sf_ms();
        st_load_done(0);
        sf_gen = 0;
        sf_al_seal();
        sf_bl_seal = wsub(sf_ms(), t0);
    }
    return 0;
}

@span(addr20, 20, bal32, 32, code, code_len) fn prestate_account(addr20: u64, bal32: u64, nonce: Nonce, code: u64, code_len: Len) -> u64 {
    sf_init();
    if sf_gen == 0 {
        return 0;
    }
    let hk = bufaddr(sf_tb);
    let ch = bufaddr(sf_tb) + 32;
    st_keccak256(addr20, 20, hk);
    st_keccak256(code, code_len, ch);
    if code_len > 0 {
        let d = st_load_code(ch, code_len);
        if d == 0 {
            exit(90);
        }
        rlp_copy(st_cbuf(d, code_len), code, code_len);
    }
    if st_load_acct(addr20, hk, nonce, bal32, ch) == 0 {
        exit(90);
    }
    sf_gen_n = wadd(sf_gen_n, 1);
    return 0;
}

@span(addr20, 20, key32, 32, val32, 32) fn prestate_slot(addr20: u64, key32: u64, val32: u64) -> u64 {
    sf_init();
    if sf_gen == 0 {
        return 0;
    }
    let a = st_aget(addr20);
    if a == 0 {
        st_keccak256(addr20, 20, bufaddr(sf_tb));
        a = st_load_acct(addr20, bufaddr(sf_tb), 0, bufaddr(sf_tb) + 64, bufaddr(st_keb));
        st_zero32(st_ar(a) + ST_A_BAL);
        sf_gen_n = wadd(sf_gen_n, 1);
    }
    st_keccak256(key32, 32, bufaddr(sf_tb) + 32);
    if st_load_slot(a, key32, bufaddr(sf_tb) + 32, val32) == 0 {
        exit(90);
    }
    return 0;
}

// The alloc's TIP-1108 config commitment: addr20's account (an empty one
// when the alloc has none yet) carries h32 (drivers/engine_admit.tl's K
// lines, tests/node/adm_fast_diff's registered senders).
@span(addr20, 20, h32, 32) fn prestate_cc(addr20: u64, h32: u64) -> u64 {
    sf_init();
    if sf_gen == 0 {
        return 0;
    }
    let a = st_aget(addr20);
    if a == 0 {
        st_keccak256(addr20, 20, bufaddr(sf_tb));
        a = st_load_acct(addr20, bufaddr(sf_tb), 0, bufaddr(sf_tb) + 64, bufaddr(st_keb));
        if a == 0 || a == ST_FULL {
            exit(90);
        }
        st_zero32(st_ar(a) + ST_A_BAL);
        sf_gen_n = wadd(sf_gen_n, 1);
    }
    st_cp32(st_ar(a) + ST_A_CC, h32);
    return 0;
}

@total fn witness_node(p: u64, n: u64) -> u64 {
    return 0;
}

// ---- stacked blocks ----
// The voter applies a candidate's unfinalized ancestors and then the
// candidate itself, each with bk_state_begin_block ... state_root, with no
// commit in between, and then bk_state_abort (all of them) or bk_state_commit
// (all of them). The first bk_state_begin_block since the last commit or abort
// opens the journal (tl-store's, st_begin_one); a later one stacks on it:
// it checks the parent root against the root of everything applied so far
// and keeps the journal, so state_root covers the committed state plus
// every pending block, state_revert works per tx inside the top block and
// bk_state_abort / bk_state_commit take every pending block.

var sf_stacked: u64;          // blocks stacked on an open one (stats)

// bk_state_begin_block's parent root and ovl_open's and ovl_drop's digest:
// 0 (no parent root, the committed head, the open block) or 32 bytes.
// Every use tests it for 0 first or passes it on to a reader that does
// (sf_parent_root, st_begin_one).
@trusted("p is 0 or a caller's 32-byte root or digest (state_begin_block, ovl_open and ovl_drop take 0 for no parent root, the committed head or the open block); its readers test it for 0 first") @span(return, 32) fn sf_r32(p: u64) -> u64 {
    return p;
}

@refines(rs_begin, rk_check_all) fn bk_state_begin_block(number: BlockNum, parent_root32_in: StateRoot) -> u64 {
    sf_init();
    if st_in_block == 0 && sf_open == 0 {
        ovl_settle();               // a block on the committed head: at it
    }
    sf_exec_full();
    // block 1 over a state-bloat dump: block 0's header root names the
    // bloated state (sf_parent_root, "state-bloat dump" below)
    let parent_root32 = sf_parent_root(number, sf_r32(parent_root32_in));
    if st_in_block == 0 {
        sf_blk_first = number;
        return st_begin_one(number, parent_root32);
    }
    if parent_root32 != 0 && sr3_here() == 1 {
        let rb = bufaddr(sf_tb) + 128;
        state_root(rb);
        if st_eq(rb, parent_root32, 32) == 0 {
            return IfRes.Invalid;
        }
    }
    st_number = number;
    sf_stacked = wadd(sf_stacked, 1);
    return IfRes.Ok;
}

// ---- existence ----

@span(addr20, 20) fn bk_state_exists(addr20: u64) -> u64 {
    let a = st_aget(addr20);
    if a == 0 {
        return 0;
    }
    return load64(st_ar(a) + ST_A_EXISTS);
}

@span(addr20, 20) fn bk_state_has_storage(addr20: u64) -> u64 {
    let a = st_aget(addr20);
    if a == 0 {
        return 0;
    }
    let ar = st_ar(a);
    if load64(ar + ST_A_EXISTS) == 0 {
        return 0;
    }
    if st_fetch == 1 && load64(ar + ST_A_PSEQ) == 0 {
        st_back(StBack.LoadAll, a, 0, 0);
    }
    let s = load64(ar + ST_A_SLOTS);
    let n = 0;
    while s != 0 && n < ST_LIST_MAX fuel ST_LIST_MAX {
        let sr = st_sr(s);
        if st_is_zero32(sr + ST_S_VAL) == 0 {
            return 1;
        }
        n = n + 1;
        s = load64(sr + ST_S_NEXT);
    }
    return 0;
}

// ---- overlays ----

@span(d32, 32) fn sf_find(d32: u64) -> u64 {
    let i = 0;
    while i < SF_OV_MAX fuel SF_OV_MAX {
        if sf_ov_live[i] == 1 && st_eq(bufaddr(sf_ov_dg) + 32 * i, d32, 32) == 1 {
            return i;
        }
        i = i + 1;
    }
    return SF_NONE;
}

// Writes one side (0 before, 1 after) of record r back to its table record.
@span(r, SF_REC) @pre(side <= 1) fn sf_put(r: u64, side: u64) -> u64 {
    let v = st_sl(r, SF_REC, 16 + SF_SIDE * side, SF_SIDE);
    if load64(r) == 1 {
        let a = st_ar(load64(r + 8));
        store64(a + ST_A_NONCE, load64(v));
        store64(a + ST_A_EXISTS, load64(v + 8));
        st_cp32(a + ST_A_BAL, v + 16);
        st_cp32(a + ST_A_CH, v + 48);
        st_cp32(a + ST_A_CC, v + 80);
        st_dirty_a(a);
    } else {
        let s = st_sr(load64(r + 8));
        st_cp32(s + ST_S_VAL, v + 16);
        st_dirty_s(s);
    }
    sf_applied = wadd(sf_applied, 1);
    return 0;
}

@pre(i < SF_OV_MAX) fn sf_unapply(i: u64) -> u64 {
    let k = sf_ov_rn[i];
    let rs = sf_ov_rs[i];
    if k > SF_RECS {
        exit(92);
    }
    while k > 0 fuel SF_RECS {
        k = k - 1;
        sf_put(sf_rec(wadd(rs, k)), 0);
    }
    return 0;
}

@pre(i < SF_OV_MAX) fn sf_apply(i: u64) -> u64 {
    let n = sf_ov_rn[i];
    let rs = sf_ov_rs[i];
    if n > SF_RECS {
        exit(92);
    }
    let k = 0;
    while k < n fuel SF_RECS {
        sf_put(sf_rec(wadd(rs, k)), 1);
        k = k + 1;
    }
    return 0;
}

// Positions the state at overlay x (SF_NONE: the committed head). An
// overlay's parent is a slot below SF_OV_MAX or SF_NONE.
fn sf_position(x: u64) -> u64 {
    let n = 0;
    let c = x;
    while c < SF_OV_MAX && n < SF_OV_MAX fuel SF_OV_MAX {
        n = n + 1;
        c = sf_ov_par[c];
    }
    c = x;
    let k = n;
    while c < SF_OV_MAX && k > 0 fuel SF_OV_MAX {
        k = k - 1;
        sf_tp[k] = c;
        c = sf_ov_par[c];
    }
    let p = 0;
    while p < n && p < sf_depth && sf_path[p] == sf_tp[p] fuel SF_OV_MAX {
        p = p + 1;
    }
    sf_tat();
    let d = sf_depth;
    while d > p fuel SF_OV_MAX {
        d = d - 1;
        sf_depth = d;
        sf_unapply(sf_path[d]);
        sf_tat();
    }
    d = sf_depth;
    while d < n fuel SF_OV_MAX {
        let o = sf_tp[d];
        sf_apply(o);
        sf_path[d] = o;
        d = d + 1;
        sf_depth = d;
        sf_tat();
    }
    return 0;
}

// Each position sf_position passes through (the committed head, or the
// overlay at the end of sf_path[0..sf_depth)): when it is sf_tpos and the
// tries are unchanged since, sf_tclean drops the marks there, so only the
// records written after it stay dirty (the tries at an ancestor of the
// target leave the next root just the overlays above it to insert).
fn sf_tat() -> u64 {
    let at = 1;
    if sf_depth > 0 { at = sf_path[sf_depth - 1] + 2; }
    if sf_tpos == at && sf_tgen == st_tgen && st_in_block == 0 { sf_tclean(); }
    return 0;
}

// The tables are at sf_tpos and the tries unchanged since: every dirty
// record holds its trie leaf's value, so the marks go and the root stays.
fn sf_tclean() -> u64 {
    sf_undirty();
    st_root_ok = 1;
    sf_n_tclean = wadd(sf_n_tclean, 1);
    return 0;
}

// Every dirty mark dropped (the dirty lists emptied; the records keep
// their values).
fn sf_undirty() -> u64 {
    let n = st_dan;
    if n > ST_D_CAP {
        exit(83);
    }
    if n > 0 {
        let da = st_da_s();
        let i = 0;
        while i < n fuel ST_D_CAP {
            store64(st_ar(load64(da + 8 * i)) + ST_A_DIRTY, 0);
            i = i + 1;
        }
    }
    st_dan = 0;
    n = st_dsn;
    if n > ST_D_CAP {
        exit(83);
    }
    if n > 0 {
        let ds = st_ds_s();
        let i = 0;
        while i < n fuel ST_D_CAP {
            store64(st_sr(load64(ds + 8 * i)) + ST_S_DIRTY, 0);
            i = i + 1;
        }
    }
    st_dsn = 0;
    return 0;
}

// After overlay slots were freed: a freed sf_tpos is unknown again.
@total fn sf_tfreed() -> u64 {
    if sf_tpos >= 2 && sf_ov_live[sf_tpos - 2] != 1 {
        sf_tpos = 0;
    }
    return 0;
}

@span(d32, 32) fn ovl_head(d32: u64) -> u64 {
    sf_init();
    st_cp32(bufaddr(sf_hb), d32);
    return IfRes.Ok;
}

@refines(rs_ovl_open, rk_check_all) fn ovl_open(d32: u64) -> u64 {
    sf_init();
    if sf_gen == 1 && sf_gen_n > 0 {
        st_load_done(0);
        sf_gen = 0;
    }
    if st_in_block == 1 {
        bk_state_abort();
    }
    sf_open = 0;
    let x = SF_NONE;
    if d32 != 0 && st_eq(sf_r32(d32), bufaddr(sf_hb), 32) == 0 {
        x = sf_find(sf_r32(d32));
        if x >= SF_OV_MAX {
            return IfRes.Invalid;
        }
    }
    sf_lazy_set(0);
    sf_position(x);
    sf_open = 1;
    sf_open_par = x;
    return IfRes.Ok;
}

// A new capture-set epoch for n journal entries, in the other buffer: its
// cells are the first power of two at least twice n (at least 4096, at
// most SF_SET), so a block touches a few MB of the table rather than
// faulting in and missing on all of it.
@range(SF_SET - 1) var sf_set_m: u64;
fn sf_set_epoch(n: u64) -> u64 {
    sf_epoch = wadd(sf_epoch, 1);
    let b = 1 - (sf_set_b & 1);
    sf_set_b = b;
    sf_set_c = SF_SET * b;
    let m = 4096;
    let i = 0;
    while i < 11 && m < SF_SET && m / 2 < n fuel 11 {
        m = m * 2;
        i = i + 1;
    }
    if m > SF_SET {
        m = SF_SET;
    }
    sf_set_m = m - 1;
    sf_sb_ep[b] = sf_epoch;
    sf_sb_m[b] = m - 1;
    sf_sb_ov[b] = SF_NONE;
    return 0;
}
unitless sf_set_epoch "starts a new generation of the capture set's cells and returns 0; that generation is not a consensus epoch";

// 1 when record pointer e is new to the capture set this epoch.
fn sf_set_add(e: u64) -> u64 {
    if sf_set_key == 0 || sf_set_ep == 0 {
        exit(91);
    }
    let m = sf_set_m;
    let c = sf_set_c;
    let h = (wmul(e >> 3, 0x9E3779B97F4A7C15) >> 40) & m;
    let n = 0;
    while n <= m fuel SF_SET {
        let q = 8 * ((c + h) & (SF_SET2 - 1));
        if load64(sf_set_ep + q) != sf_epoch {
            store64(sf_set_ep + q, sf_epoch);
            store64(sf_set_key + q, e);
            return 1;
        }
        if load64(sf_set_key + q) == e {
            return 0;
        }
        h = (h + 1) & m;
        n = n + 1;
    }
    exit(91);
    return 0;
}

@refines(rs_ovl_seal, rk_check_all) @span(d32, 32) fn ovl_seal(d32: u64) -> u64 {
    sf_init();
    if sf_open == 0 || st_in_block == 0 || sf_find(d32) != SF_NONE {
        return IfRes.Invalid;
    }
    let slot = 0;
    while slot < SF_OV_MAX && sf_ov_live[slot] == 1 fuel SF_OV_MAX {
        slot = slot + 1;
    }
    if slot == SF_OV_MAX {
        return IfRes.Invalid;
    }
    // the tries hold the block's post-state when its root was the last
    // thing computed (see sf_tpos)
    let tok = 0;
    if st_root_ok == 1 && st_dan == 0 && st_dsn == 0 {
        tok = 1;
    }
    let jn = st_jn;
    sf_set_epoch(jn);
    let rs = sf_pn;
    let j = 0;
    while j < jn fuel ST_J_CAP {
        let jr = st_jent(j);
        let e = load64(jr + 8);
        if sf_set_add(e) == 1 {
            // sf_rec halts (92) past the pool
            let r = sf_rec(sf_pn);
            let kind = load64(jr);
            store64(r, kind);
            store64(r + 8, e);
            if kind == 1 {
                let a = st_ar(e);
                store64(r + 16, load64(jr + 16));
                store64(r + 24, load64(jr + 24) & 1);
                st_cp32(r + 32, jr + 32);
                st_cp32(r + 64, jr + 64);
                st_cp32(r + 96, jr + 96);
                store64(r + 128, load64(a + ST_A_NONCE));
                store64(r + 136, load64(a + ST_A_EXISTS));
                st_cp32(r + 144, a + ST_A_BAL);
                st_cp32(r + 176, a + ST_A_CH);
                st_cp32(r + 208, a + ST_A_CC);
                if st_eq(r + 16, r + 128, SF_SIDE) == 0 {
                    sf_pn = wadd(sf_pn, 1);
                }
            } else {
                let s = st_sr(e);
                st_cp32(r + 32, jr + 32);
                st_cp32(r + 144, s + ST_S_VAL);
                if st_eq(r + 32, r + 144, 32) == 0 {
                    sf_pn = wadd(sf_pn, 1);
                }
            }
        }
        j = j + 1;
    }
    if tsf_seal() == 1 && sf_pn > rs {
        sf_pn = sf_pn - 1;
    }
    st_commit_one();
    sf_ov_live[slot] = 1;
    sf_ov_num[slot] = st_number;
    sf_ov_first[slot] = sf_blk_first;
    sf_ov_par[slot] = sf_open_par;
    sf_ov_rs[slot] = rs;
    sf_ov_rn[slot] = wsub(sf_pn, rs);
    st_cp32(bufaddr(sf_ov_dg) + 32 * slot, d32);
    // the path holds live overlays only, so it is shorter than SF_OV_MAX
    // while a slot was free
    let dp = sf_depth;
    if dp >= SF_OV_MAX {
        exit(93);
    }
    sf_path[dp] = slot;
    sf_depth = dp + 1;
    sf_open = 0;
    // this seal's capture set holds every record the overlay has
    sf_ov_ep[slot] = sf_epoch;
    sf_sb_ov[sf_set_b & 1] = slot;
    // without a root the tries stay where they were (sf_tpos, still live)
    if tok == 1 { sf_tpos = slot + 2; sf_tgen = st_tgen; }
    if sf_ml != 0 && sf_mlbuf != 0 {
        let wn = ovl_dump(d32, sf_mlbuf, SF_MLBUF);
        if wn == SF_WS_NONE {
            sf_mlbad = 1;
        } else {
            sf_ml_op(1, d32, sf_dig(sf_open_par), st_number, sf_mlat(0, wn), wn);
        }
    }
    return IfRes.Ok;
}

// The digest of overlay o, the committed head's for SF_NONE.
@span(return, 32) fn sf_dig(o: u64) -> u64 {
    if o >= SF_OV_MAX {
        return bufaddr(sf_hb);
    }
    return bufaddr(sf_ov_dg) + 32 * o;
}

// 1 when overlay i is x or descends from it.
fn sf_under(i: u64, x: u64) -> u64 {
    let c = i;
    let n = 0;
    while c < SF_OV_MAX && n < SF_OV_MAX fuel SF_OV_MAX {
        if c == x {
            return 1;
        }
        c = sf_ov_par[c];
        n = n + 1;
    }
    return 0;
}

@total fn sf_gc() -> u64 {
    let i = 0;
    while i < SF_OV_MAX fuel SF_OV_MAX {
        if sf_ov_live[i] == 1 {
            return 0;
        }
        i = i + 1;
    }
    sf_pn = 0;
    return 0;
}

@refines(rs_ovl_drop, rk_check_all) fn ovl_drop(d32: u64) -> u64 {
    sf_init();
    if d32 == 0 {
        if st_in_block == 1 {
            bk_state_abort();
        }
        sf_open = 0;
        return IfRes.Ok;
    }
    let dg = sf_r32(d32);
    let x = sf_find(dg);
    if x >= SF_OV_MAX || st_in_block == 1 {
        return IfRes.Invalid;
    }
    let p = 0;
    while p < sf_depth && sf_path[p] != x fuel SF_OV_MAX {
        p = p + 1;
    }
    let d = sf_depth;
    while d > p fuel SF_OV_MAX {
        d = d - 1;
        sf_depth = d;
        if tsf_drop() == 0 {
            sf_unapply(sf_path[d]);
        }
    }
    let i = 0;
    while i < SF_OV_MAX fuel SF_OV_MAX {
        if sf_ov_live[i] == 1 && sf_under(i, x) == 1 {
            sf_ov_live[i] = 2;
        }
        i = i + 1;
    }
    i = 0;
    while i < SF_OV_MAX fuel SF_OV_MAX {
        if sf_ov_live[i] == 2 {
            sf_ov_live[i] = 0;
        }
        i = i + 1;
    }
    sf_gc();
    sf_tfreed();
    if sf_ml != 0 {
        sf_ml_op(3, dg, dg, 0, bufaddr(sf_mlhb), 0);
    }
    return IfRes.Ok;
}

@refines(rs_ovl_commit, rk_check_all) @span(d32, 32) fn ovl_commit(d32: u64) -> u64 {
    sf_init();
    let x = sf_find(d32);
    if x >= SF_OV_MAX || st_in_block == 1 {
        return IfRes.Invalid;
    }
    sf_lazy_set(0);
    sf_position(x);
    if st_fetch == 1 {
        // the disk store (node/state_disk2.tl): the path is final
        st_back(StBack.Final, sf_ov_num[x], 0, 0);
    }
    // the mempool process's stream: each overlay on the committed path,
    // oldest first, as a commit's write set (op 5)
    if sf_m2on() == 1 {
        let g = 0;
        while g < sf_depth fuel SF_OV_MAX {
            sf_m2_ovl(sf_path[g]);
            g = g + 1;
        }
    }
    let h = 0;
    while h < sf_depth fuel SF_OV_MAX {
        let o = sf_path[h];
        if if_nohist == 0 {
            sfh_file(sf_ov_first[o], sf_ov_num[o], sf_ov_rs[o], sf_ov_rn[o]);
        }
        h = h + 1;
    }
    // live: 1 kept, 2 on the committed path, 3 a fork (dropped)
    let i = 0;
    while i < SF_OV_MAX fuel SF_OV_MAX {
        if sf_ov_live[i] == 1 {
            if sf_under(x, i) == 1 {
                sf_ov_live[i] = 2;
            } else if sf_under(i, x) == 0 {
                sf_ov_live[i] = 3;
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < SF_OV_MAX fuel SF_OV_MAX {
        let q = sf_ov_par[i];
        if sf_ov_live[i] == 1 && q < SF_OV_MAX {
            if sf_ov_live[q] == 2 {
                sf_ov_par[i] = SF_NONE;
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < SF_OV_MAX fuel SF_OV_MAX {
        if sf_ov_live[i] > 1 {
            sf_ov_live[i] = 0;
        }
        i = i + 1;
    }
    sf_depth = 0;
    st_cp32(bufaddr(sf_hb), d32);
    // the tries at the committed overlay are at the head now; at the old
    // head, or at a freed overlay, they are not
    if sf_tpos == x + 2 {
        sf_tpos = 1;
    } else if sf_tpos == 1 {
        sf_tpos = 0;
    }
    sf_tfreed();
    sf_gc();
    sf_compact();
    if sf_ml != 0 {
        sf_ml_op(2, d32, d32, 0, bufaddr(sf_mlhb), 0);
    }
    if st_fetch == 1 { st_back(StBack.Idle, 0, 0, 0); }
    return IfRes.Ok;
}

// ovl_commit ends with StBack.Idle on a disk store (st_fetch 1), as
// store/state.tl's st_commit_one does: the commit is over, and
// STATE_FILES=disk2 may empty the tables there (node/state_disk2_ev.tl).

// Moves the live overlays' records to the front of the pool, in pool order
// (each moves down, so a forward word copy is safe), and frees the rest.
fn sf_compact() -> u64 {
    sf_cgen = wadd(sf_cgen, 1);
    let to = 0;
    let r = 0;
    while r < SF_OV_MAX fuel SF_OV_MAX {
        r = r + 1;
        let m = SF_NONE;
        let i = 0;
        while i < SF_OV_MAX fuel SF_OV_MAX {
            if sf_ov_live[i] == 1 && sf_cm[i] != sf_cgen {
                if m >= SF_OV_MAX {
                    m = i;
                } else if sf_ov_rs[i] < sf_ov_rs[m] {
                    m = i;
                }
            }
            i = i + 1;
        }
        if m >= SF_OV_MAX {
            break;
        }
        sf_cm[m] = sf_cgen;
        let rs = sf_ov_rs[m];
        let rn = sf_ov_rn[m];
        if rn > SF_RECS {
            exit(92);
        }
        if rs != to {
            // record by record, forward: each moves down
            let k = 0;
            while k < rn fuel SF_RECS {
                sf_rcopy(sf_rec(wadd(to, k)), sf_rec(wadd(rs, k)));
                k = k + 1;
            }
            sf_ov_rs[m] = to;
        }
        to = wadd(to, rn);
    }
    sf_pn = to;
    return 0;
}

// Record s copied to record d.
@span(d, SF_REC, s, SF_REC) fn sf_rcopy(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < 30 fuel 30 {
        store64(d + 8 * i, load64(s + 8 * i));
        i = i + 1;
    }
    return 0;
}

@total fn ovl_on() -> u64 { return 1; }

@span(d32, 32) fn ovl_has(d32: u64) -> u64 {
    sf_init();
    if sf_find(d32) == SF_NONE {
        return 0;
    }
    return 1;
}

@total fn ovl_max() -> u64 { return SF_OV_MAX; }

// The digest of live overlay slot i (sf_ov_dg), else 0.
@total fn ovl_nth(i: u64) -> u64 {
    if i >= SF_OV_MAX || sf_ov_live[i] != 1 {
        return 0;
    }
    return bufaddr(sf_ov_dg) + 32 * i;
}

@refines(rs_ovl_home, rk_check_all) fn ovl_home() -> u64 {
    sf_init();
    if sf_gen == 1 && sf_gen_n > 0 {
        st_load_done(0);
        sf_gen = 0;
    }
    if st_in_block == 1 {
        bk_state_abort();
    }
    sf_open = 0;
    sf_lazy_set(0);
    sf_position(SF_NONE);
    return IfRes.Ok;
}

// ovl_home without the positioning: the head is due (sf_lazy) while sealed
// overlays stay applied; with none applied it is ovl_home.
fn ovl_home_lazy() -> u64 {
    sf_init();
    if sf_depth == 0 {
        return ovl_home();
    }
    if sf_gen == 1 && sf_gen_n > 0 {
        st_load_done(0);
        sf_gen = 0;
    }
    if st_in_block == 1 {
        bk_state_abort();
    }
    sf_open = 0;
    sf_lazy_set(1);
    sf_n_lazy = wadd(sf_n_lazy, 1);
    return IfRes.Ok;
}

@total fn sf_lazy_set(v: u64) -> u64 {
    sf_lazy = v;
    bk_home_due = v;
    return 0;
}

// The head positioned when it is due (sf_lazy): every reader of the
// committed state outside a block calls this (or node/state_api.tl's
// readers bk_state_home_a / bk_state_home_s) first.
fn ovl_settle() -> u64 {
    if sf_lazy == 0 {
        bk_home_due = 0;
        return IfRes.Ok;
    }
    sf_lazy_set(0);
    if sf_open == 1 || st_in_block == 1 {
        // never: ovl_open and a block's begin end the lazy head
        return IfRes.Ok;
    }
    sf_n_settle = wadd(sf_n_settle, 1);
    sf_position(SF_NONE);
    return IfRes.Ok;
}

// 1 when table record e (an account or slot record pointer) holds the
// head's value though the head is lazy: no overlay on sf_path wrote e.
// Each must be one whose capture set is still whole in a buffer (its
// ovl_seal filled it and no later epoch took that buffer: the last two
// seals' overlays, as a block sealed on the block sealed just before
// leaves them) and must not hold e. 0 when one may have written it.
fn sf_lz_clean(e: u64) -> u64 {
    if sf_depth > SF_SETS || sf_set_key == 0 || sf_set_ep == 0 {
        return 0;
    }
    let d = 0;
    if tsf_top() == 1 && sf_depth > 0 {
        d = sf_depth - 1;
    }
    while d < sf_depth && d < SF_SETS fuel SF_SETS {
        let o = sf_path[d];
        let b = 0;
        if sf_sb_ov[0] != o || sf_ov_ep[o] == 0 || sf_sb_ep[0] != sf_ov_ep[o] {
            b = 1;
            if sf_sb_ov[1] != o || sf_ov_ep[o] == 0 || sf_sb_ep[1] != sf_ov_ep[o] {
                return 0;
            }
        }
        if sf_set_has(b, e) == 1 {
            return 0;
        }
        d = d + 1;
    }
    return 1;
}

// 1 when buffer b's newest epoch holds record pointer e (sf_set_add's
// probe, read only; a full probe answers 1).
@pre(b < SF_SETS) fn sf_set_has(b: u64, e: u64) -> u64 {
    if sf_set_key == 0 || sf_set_ep == 0 {
        return 1;
    }
    let m = sf_sb_m[b] & (SF_SET - 1);
    let ep = sf_sb_ep[b];
    let c = SF_SET * b;
    let h = (wmul(e >> 3, 0x9E3779B97F4A7C15) >> 40) & m;
    let n = 0;
    while n <= m fuel SF_SET {
        let q = 8 * ((c + h) & (SF_SET2 - 1));
        if load64(sf_set_ep + q) != ep {
            return 0;
        }
        if load64(sf_set_key + q) == e {
            return 1;
        }
        h = (h + 1) & m;
        n = n + 1;
    }
    return 1;
}

// node/state_api.tl's account readers while the head is lazy: addr20's
// account at the head (whole 1: its storage too, bk_state_has_storage).
// An account with no record, or whose record no lazy overlay wrote
// (sf_lz_clean), reads the same as at the head (records are never removed: a
// destroy clears one); else the head is positioned.
@span(addr20, 20) fn bk_state_home_a(addr20: u64, whole: u64) -> u64 {
    if sf_lazy == 0 || tsf_lazy() == 1 {
        return 0;
    }
    if whole == 0 && st_fetch == 0 {
        let a = st_aget(addr20);
        if a == 0 || sf_lz_clean(a) == 1 {
            sf_n_lzskip = wadd(sf_n_lzskip, 1);
            return 0;
        }
    }
    return ovl_settle();
}

// The slot reader's (state_sload): as bk_state_home_a for slot slot32's
// record of addr20's account.
@span(addr20, 20, slot32, 32) fn bk_state_home_s(addr20: u64, slot32: u64) -> u64 {
    if sf_lazy == 0 || tsf_lazy() == 1 {
        return 0;
    }
    if st_fetch == 0 {
        let a = st_aget(addr20);
        let s = 0;
        if a != 0 {
            s = st_sget(st_ar(a), slot32);
        }
        if a == 0 || s == 0 || sf_lz_clean(s) == 1 {
            sf_n_lzskip = wadd(sf_n_lzskip, 1);
            return 0;
        }
    }
    return ovl_settle();
}

// ---- history ----

const SFH_POOL = 1073741824;   // record ring bytes mapped (mmap, touched as used): the most TL_SFH_MB takes
const SFH_MBDEF = 256;         // the ring's default size in MiB (node/val_glue.tl reads TL_SFH_MB into nd_sfh_mb)
const SFH_N = 8192;            // blocks indexed by number % SFH_N (> node/rpc_proof.tl's window)
const SFH_CAP = 4473924;       // records the ring holds: SFH_POOL / SF_REC

@range(140737488355328) var sfh_pool: u64;
var sfh_zrec: [u8; 240];       // sfh_rec's record if the ring is unmapped (nd_mmap halts first)
@range(4473924) var sfh_cap: u64;              // records the ring holds: nd_sfh_mb MiB of SF_REC records (sfh_init)
var sfh_w: u64;                // records filed so far
var sfh_num: [u64; SFH_N];      // number + 1 of the block filed in the cell, 0 none
var sfh_from: [u64; SFH_N];     // the number below the first block its records cover
var sfh_rs: [u64; SFH_N];       // its first record (in sfh_w's count)
var sfh_rn: [u64; SFH_N];
var sfh_top: u64;              // number + 1 of the last block filed
@range(SFH_N - 1) var sfh_chain: [u64; SFH_N];    // sfh_goto's cells, newest first
@capacity(SFH_N, full) var sfh_cn: u64;
var sfh_pos: u64;              // 1 while positioned at an older block
var sfh_blocks: u64;           // blocks filed (stats)
var sfh_pc: u64;               // store/state.tl st_ahead's chunk of the ring (TL_NOCOW)

// Record i of the ring (mapped on first use: sfh_init).
@total @span(return, SF_REC) fn sfh_rec(i: u64) -> u64 {
    sfh_init();
    if sfh_pool == 0 {
        return bufaddr(sfh_zrec);
    }
    let c = sfh_cap;
    if c == 0 || c > SFH_CAP {
        c = SFH_CAP;
    }
    return sfh_pool + SF_REC * (i % c);
}

// The ring's records in use (sfh_cap once mapped, else SFH_CAP).
@total fn sfh_capx() -> u64 {
    let c = sfh_cap;
    if c == 0 || c > SFH_CAP {
        return SFH_CAP;
    }
    return c;
}

@total @once fn sfh_init() -> u64 {
    if sfh_pool == 0 {
        sfh_pool = nd_mmap(SFH_POOL);
        nd_pool_note(sfh_pool, SFH_POOL, ND_P_SFH_POOL);
        // the ring wraps at sfh_mb MiB: only that much of the mapping is
        // ever touched. A block whose records were overwritten answers
        // unavailable (sfh_goto), as past the ring before.
        let mb = nd_sfh_mb;            // TL_SFH_MB (node/hex.tl), 16 .. 1024
        if mb == 0 {
            mb = SFH_MBDEF;
        }
        if mb < 16 {
            mb = 16;
        }
        if mb > 1024 {
            mb = 1024;
        }
        let c = mb * 1048576 / SF_REC;
        if c > SFH_CAP {
            c = SFH_CAP;
        }
        sfh_cap = c;
    }
    return 0;
}

// A new block number n: forget filed blocks at or above it (a block filed
// again after a reorg, or a gap) so a chain never crosses them.
// (Returns n's cell, n % SFH_N.)
fn sfh_open(first: u64, n: u64) -> u64 {
    sfh_init();
    if sfh_top > first {
        // every cell holding a block in first..sfh_top - 1
        let span = sfh_top - first;
        if span > SFH_N {
            let c = 0;
            while c < SFH_N fuel SFH_N {
                let num = sfh_num[c];
                if num > first && num <= sfh_top {
                    sfh_num[c] = 0;
                }
                c = c + 1;
            }
        } else {
            let i = 0;
            while i < span fuel SFH_N {
                let m = wadd(first, i);
                if sfh_num[m % SFH_N] == wadd(m, 1) {
                    sfh_num[m % SFH_N] = 0;
                }
                i = i + 1;
            }
        }
    }
    let c = n % SFH_N;
    sfh_num[c] = 0;
    sfh_rs[c] = sfh_w;
    sfh_rn[c] = 0;
    sfh_from[c] = SF_NONE;
    if first > 0 {
        sfh_from[c] = first - 1;
    }
    return c;
}

@pre(c < SFH_N) fn sfh_close(c: u64, n: u64) -> u64 {
    sfh_num[c] = wadd(n, 1);
    sfh_top = wadd(n, 1);
    sfh_blocks = wadd(sfh_blocks, 1);
    return 0;
}

// Files blocks first..n from the k pool records from rs on (an overlay's:
// before, after). sfh_open maps the ring (sfh_cap is SFH_CAP from then on).
fn sfh_file(first: u64, n: u64, rs: u64, k: u64) -> u64 {
    let c = n % SFH_N;
    sfh_open(first, n);
    if k > SF_RECS {
        exit(92);
    }
    let i = 0;
    while i < k fuel SF_RECS {
        sfh_pc = st_ahead(sfh_pool, SFH_POOL, SF_REC * (sfh_w % sfh_capx()) + SF_REC - 8, sfh_pc);
        sf_rcopy(sfh_rec(sfh_w), sf_rec(wadd(rs, i)));
        sfh_w = wadd(sfh_w, 1);
        i = i + 1;
    }
    sfh_rn[c] = k;
    return sfh_close(c, n);
}

// Files the open journal (every block since the last commit) as ovl_seal
// reads it: per table record its first journal entry (before) and its
// current value (after), unchanged ones left out.
fn sfh_file_journal() -> u64 {
    let c = st_number % SFH_N;
    sfh_open(sf_blk_first, st_number);
    let jn = st_jn;
    sf_set_epoch(jn);
    let j = 0;
    while j < jn fuel ST_J_CAP {
        let jr = st_jent(j);
        let e = load64(jr + 8);
        if sf_set_add(e) == 1 {
            sfh_pc = st_ahead(sfh_pool, SFH_POOL, SF_REC * (sfh_w % sfh_capx()) + SF_REC - 8, sfh_pc);
            let r = sfh_rec(sfh_w);
            let kind = load64(jr);
            store64(r, kind);
            store64(r + 8, e);
            let same = 1;
            if kind == 1 {
                let a = st_ar(e);
                store64(r + 16, load64(jr + 16));
                store64(r + 24, load64(jr + 24) & 1);
                st_cp32(r + 32, jr + 32);
                st_cp32(r + 64, jr + 64);
                st_cp32(r + 96, jr + 96);
                store64(r + 128, load64(a + ST_A_NONCE));
                store64(r + 136, load64(a + ST_A_EXISTS));
                st_cp32(r + 144, a + ST_A_BAL);
                st_cp32(r + 176, a + ST_A_CH);
                st_cp32(r + 208, a + ST_A_CC);
                same = st_eq(r + 16, r + 128, SF_SIDE);
            } else {
                let s = st_sr(e);
                st_cp32(r + 32, jr + 32);
                st_cp32(r + 144, s + ST_S_VAL);
                same = st_eq(r + 32, r + 144, 32);
            }
            if same == 0 {
                sfh_w = wadd(sfh_w, 1);
                sfh_rn[c] = wadd(sfh_rn[c], 1);
            }
        }
        j = j + 1;
    }
    return sfh_close(c, st_number);
}

// STATE_FILES=disk2 (node/state_disk2.tl): the last block committed into the
// node's store, whose state the tables then stand on (0: a fresh store, or
// memory mode). A restart anchors at it (val_glue.tl's vg_store_replay).
fn sf_store_block() -> u64 {
    if st_fetch == 0 {
        return 0;
    }
    return st_back(StBack.Block, 0, 0, 0);
}

@refines(rs_commit, rk_check_all) fn bk_state_commit() -> u64 {
    sf_init();
    if st_in_block == 1 && sf_gen == 0 && if_nohist == 0 {
        sfh_file_journal();      // only node/rpc_proof_full.tl reads it
    }
    if st_in_block == 1 && ((sf_ml != 0 && sf_mlc == 1) || sf_m2 != 0) {
        sf_ml_commit();
    }
    sf_tpos = 0;
    if st_fetch == 1 && st_in_block == 1 {
        // the disk store (node/state_disk2.tl): the block is final
        st_back(StBack.Final, st_number, 0, 0);
    }
    return st_commit_one();
}

// Positions the committed state at block b (its tables and, after
// state_root, its tries): 0 done, 1 unavailable (a block open, an overlay
// positioned, b not below the last filed block, or a block between them
// overwritten or never filed). sfh_home() goes back.
@must fn sfh_goto(b: u64) -> u64 {
    sf_init();
    ovl_settle();
    if sfh_top == 0 || sfh_pos == 1 || st_in_block == 1 || sf_depth != 0 || b >= sfh_top - 1 {
        return 1;
    }
    let cur = sfh_top - 1;
    sfh_cn = 0;
    let cn = 0;
    while cn < SFH_N fuel SFH_N {
        if cur == SF_NONE || cur <= b {
            break;
        }
        let c = cur % SFH_N;
        let num = sfh_num[c];
        let rs = sfh_rs[c];
        if num == 0 || num - 1 != cur || sfh_rn[c] > sfh_cap || rs > sfh_w || sfh_w - rs > sfh_cap {
            return 1;
        }
        sfh_chain[cn] = c;
        cn = cn + 1;
        cur = sfh_from[c];
    }
    if cur != b {
        return 1;
    }
    sfh_cn = cn;
    let i = 0;
    while i < cn fuel SFH_N {
        sfh_apply(sfh_chain[i], 0);
        i = i + 1;
    }
    sfh_pos = 1;
    return 0;
}

// Puts cell c's records back: side 0 their before values, newest first
// (sfh_goto); side 1 their after values, oldest first (sfh_home).
@pre(c < SFH_N) fn sfh_apply(c: u64, side: u64) -> u64 {
    let n = sfh_rn[c];
    let rs = sfh_rs[c];
    let j = 0;
    if side == 1 {
        while j < n && j < SFH_CAP fuel SFH_CAP {
            sf_put(sfh_rec(wadd(rs, j)), 1);
            j = j + 1;
        }
        return 0;
    }
    let k = n;
    while k > 0 && j < SFH_CAP fuel SFH_CAP {
        k = k - 1;
        sf_put(sfh_rec(wadd(rs, k)), 0);
        j = j + 1;
    }
    return 0;
}

fn sfh_home() -> u64 {
    if sfh_pos == 0 {
        return 0;
    }
    let i = sfh_cn;
    let j = 0;
    while i > 0 && j < SFH_N fuel SFH_N {
        i = i - 1;
        sfh_apply(sfh_chain[i], 1);
        j = j + 1;
    }
    sfh_pos = 0;
    return 0;
}

// The oldest block sfh_goto can reach now (the last filed one when none
// below it), or SF_NONE before any block was filed.
@total fn sfh_oldest() -> u64 {
    if sfh_top == 0 {
        return SF_NONE;
    }
    let cur = sfh_top - 1;
    let n = 0;
    while n < SFH_N fuel SFH_N {
        if cur == SF_NONE {
            return 0;
        }
        let c = cur % SFH_N;
        let num = sfh_num[c];
        let rs = sfh_rs[c];
        if num == 0 || num - 1 != cur || sfh_rn[c] > sfh_cap || rs > sfh_w || sfh_w - rs > sfh_cap {
            return cur;
        }
        n = n + 1;
        cur = sfh_from[c];
    }
    return cur;
}


// ---- write sets ----
// A sealed overlay's records as keys and after values, so another process
// with the same state at the overlay's parent (the validator that forked a
// speculative build, node/propose.tl pr_fork) seals the same overlay
// without executing the block: ovl_dump writes them, ovl_load applies them
// to the open block. Record: kind 1 account: 8 kind, 24 address, 8 nonce,
// 8 exists, 32 balance, 32 code hash, 32 commitment (144); kind 2 slot: 8
// kind, 24 address, 32 slot, 32 value (96). A changed code hash is not
// carried (the code itself would be): ovl_dump answers SF_WS_NONE for it.
const SF_WS_A = 144;
const SF_WS_S = 96;
const SF_WS_C = 48;              // kind 3 (code; node/fpx.tl's mirror only): its header
const SF_WS_NONE = 18446744073709551615;
// 1: ovl_dump carries a changed code hash without its code, for a reader
// that never runs code (drivers/node_build.tl's pipelined selector).
var sf_ws_code: u64;

// Overlay d32's write set at out (cap bytes): its length, SF_WS_NONE when it
// does not fit or carries a code change.
@span(d32, 32, out, cap) fn ovl_dump(d32: u64, out: u64, cap: u64) -> u64 {
    sf_init();
    let i = sf_find(d32);
    if i >= SF_OV_MAX {
        return SF_WS_NONE;
    }
    let n = sf_ov_rn[i];
    let rs = sf_ov_rs[i];
    if n > SF_RECS {
        exit(92);
    }
    let w = 0;
    let k = 0;
    while k < n fuel SF_RECS {
        let r = sf_rec(wadd(rs, k));
        let e = load64(r + 8);
        if load64(r) == 1 {
            if w > cap || cap - w < SF_WS_A || (sf_ws_code == 0 && st_eq(r + 64, r + 176, 32) == 0) {
                return SF_WS_NONE;
            }
            sf_ws_acct(st_sl(out, cap, w, SF_WS_A), st_ar(e), load64(r + 128), load64(r + 136), r + 144, r + 176, r + 208);
            w = wadd(w, SF_WS_A);
        } else {
            if w > cap || cap - w < SF_WS_S {
                return SF_WS_NONE;
            }
            sf_ws_slot(st_sl(out, cap, w, SF_WS_S), st_sr(e), r + 144);
            w = wadd(w, SF_WS_S);
        }
        k = k + 1;
    }
    return w;
}

// Write set records: account a's address with these values, slot s's
// address and slot with value v32.
@span(p, SF_WS_A, a, ST_A_SIZE, bal32, 32, ch32, 32, cc32, 32) fn sf_ws_acct(p: u64, a: u64, nonce: Nonce, exists: u64, bal32: u64, ch32: u64, cc32: u64) -> u64 {
    store64(p, 1);
    st_zero(p + 8, 24);
    rlp_copy(p + 8, a + ST_A_ADDR, 20);
    store64(p + 32, nonce);
    store64(p + 40, exists);
    st_cp32(p + 48, bal32);
    st_cp32(p + 80, ch32);
    st_cp32(p + 112, cc32);
    return 0;
}

@span(p, SF_WS_S, s, ST_S_SIZE, v32, 32) fn sf_ws_slot(p: u64, s: u64, v32: u64) -> u64 {
    store64(p, 2);
    st_zero(p + 8, 24);
    rlp_copy(p + 8, st_ar(load64(s + ST_S_ACCT)) + ST_A_ADDR, 20);
    st_cp32(p + 32, s + ST_S_RAW);
    st_cp32(p + 64, v32);
    return 0;
}

// Applies a write set (ovl_dump's, n bytes at p) to the open block,
// journaled as execution would: IfRes.Ok, IfRes.Invalid on a bad record or a
// full slab (the caller drops the open block).
@span(p, n) fn ovl_load(p: u64, n: u64) -> u64 {
    sf_init();
    if sf_open == 0 {
        return IfRes.Invalid;
    }
    return ovl_ws_apply(p, n);
}

// A write set applied to the open block, positioned at the committed head
// or an overlay (node/fpx.tl's workers replay the follower's commits so).
@span(p, n) fn ovl_ws_apply(p: u64, n: u64) -> u64 {
    sf_init();
    if st_in_block == 0 {
        return IfRes.Invalid;
    }
    let w = 0;
    let it = 0;
    while w < n && it < SF_ITER fuel SF_ITER {
        it = it + 1;
        let left = n - w;
        if left < 8 {
            return IfRes.Invalid;
        }
        let kind = load64(st_sl(p, n, w, 8));
        if kind == 1 && left >= SF_WS_A {
            if sf_ws_set_acct(st_sl(p, n, w, SF_WS_A)) != IfRes.Ok {
                return IfRes.Invalid;
            }
            w = w + SF_WS_A;
        } else if kind == 2 && left >= SF_WS_S {
            if sf_ws_set_slot(st_sl(p, n, w, SF_WS_S)) != IfRes.Ok {
                return IfRes.Invalid;
            }
            w = w + SF_WS_S;
        } else if kind == 3 && left >= SF_WS_C {
            let qc = st_sl(p, n, w, SF_WS_C);
            let len = load64(qc + 40);
            if len > n || (len + 7) / 8 * 8 > left - SF_WS_C {
                return IfRes.Invalid;
            }
            if st_ctab == 0 {
                exit(81);
            }
            let h = st_probe_c(st_ctab, st_ccap, qc + 8);
            if st_cent(h) == 0 {
                let e = st_cnew_ent(qc + 8, len, h);
                if e == ST_FULL {
                    return IfRes.Invalid;
                }
                rlp_copy(st_cbuf(load64(st_cr(e) + 32), len), st_sl(p, n, w + SF_WS_C, len), len);
            }
            w = w + SF_WS_C + (len + 7) / 8 * 8;
        } else {
            return IfRes.Invalid;
        }
    }
    return IfRes.Ok;
}

// A kind 1 (account) and a kind 2 (slot) write set record applied to the
// open block, journaled: IfRes.Ok, IfRes.Invalid for a full slab.
@span(q, SF_WS_A) fn sf_ws_set_acct(q: u64) -> u64 {
    let a = st_amk(q + 8);
    if a == ST_FULL {
        return IfRes.Invalid;
    }
    let ar = st_ar(a);
    st_jacct(ar);
    store64(ar + ST_A_NONCE, load64(q + 32));
    store64(ar + ST_A_EXISTS, load64(q + 40));
    st_cp32(ar + ST_A_BAL, q + 48);
    st_cp32(ar + ST_A_CH, q + 80);
    st_cp32(ar + ST_A_CC, q + 112);
    st_dirty_a(ar);
    return IfRes.Ok;
}

@span(q, SF_WS_S) fn sf_ws_set_slot(q: u64) -> u64 {
    let a = st_amk(q + 8);
    if a == ST_FULL {
        return IfRes.Invalid;
    }
    let s = st_smk(st_ar(a), q + 32);
    if s == ST_FULL {
        return IfRes.Invalid;
    }
    let sr = st_sr(s);
    st_jslot(sr);
    st_cp32(sr + ST_S_VAL, q + 64);
    st_dirty_s(sr);
    return IfRes.Ok;
}

// exec/par_ahead.tl's long-lived workers, after replaying the committer's
// writes over their own state: the open block kept without filing its
// history, and the dirty marks dropped, so they never fill (a worker never
// asks for a root, so its tries may lag its tables). 0 (the other state
// files' stubs: 1, no workers).
// v 1 while a TL_PARX worker replays the committer's log (exec/par_ahead.tl
// pax_follow): store/state.tl st_nojr, no journal and no dirty marks.
@total fn state_nojr(v: u64) -> u64 { st_nojr = v; return 0; }

fn state_par_settle() -> u64 {
    sf_init();
    if st_in_block == 1 {
        st_commit_one();
    }
    return sf_undirty();
}

// A node/fpx.tl pool worker, once after its fork (state.tl st_pop_tabs).
fn state_pool_prefault() -> u64 {
    sf_init();
    return st_pop_tabs();
}

// The pipelined builder's executor under deferred sealing (node/import.tl
// imp_b_defer) never asks for a root: after each block its dirty marks go,
// so they never fill (its tries lag its tables, as a TL_PARX worker's).
fn state_dirty_drop() -> u64 {
    return sf_undirty();
}

// ---- mirror (node/vpx.tl) ----
// While sf_ml is set (the validator's verifier, with persistent TL_PAR
// workers), ovl_seal, ovl_commit and ovl_drop append what they did to a
// shared ring the workers replay over their own copies of the state, so
// each stays on the verifier's overlays and committed head without forking
// again. Entry: its length u64, op u64 (1 seal, 2 commit, 3 drop), digest
// 32, parent digest 32, number u64, then a seal's write set (ovl_dump's).
// Byte p (a monotonic position) is at sf_ml + p % sf_mlcap; the shared
// word at sf_mlw holds the length logged, worker w's at sf_mla + 8 w the
// length it replayed. sf_mlbad = 1 once an operation could not be logged
// (a code change, or no room left): the workers no longer follow.
const SF_MLE = 88;
const SF_MLBUF = 268435456 - TL_WASM * (268435456 - 16777216);   // the write set's scratch (mmap, touched as used; 16 MiB in wasm)
var sf_ml: u64;
var sf_mlcap: u64;
var sf_mlw: u64;
var sf_mla: u64;
var sf_mln: u64;
var sf_mlbad: u64;
var sf_mlbuf: u64;
var sf_mlhb: [u8; 88];        // an entry's header (SF_MLE bytes)

// The scratch logging needs (once, before ovl_mirror starts it).
fn ovl_mirror_init() -> u64 {
    sf_init();
    if sf_mlbuf == 0 {
        sf_mlbuf = nd_mmap(SF_MLBUF);
        nd_pool_note(sf_mlbuf, SF_MLBUF, ND_P_SF_MLBUF);
    }
    return 0;
}

// The k bytes at offset off of the write set scratch (halts past it).
@span(return, k) fn sf_mlat(off: u64, k: u64) -> u64 {
    if sf_mlbuf == 0 {
        exit(94);
    }
    return st_sl(sf_mlbuf, SF_MLBUF, off, k);
}

// The n bytes at p of a ring or cursor word the mirrors log to.
@trusted("p is a ring, or one of its cursor words, as ovl_mirror or ovl_mirror2 was given them (node/fpx.tl's fpx_log of FPX_LOG bytes and its fpx_ctl words, node/vpx.tl's vpx_log of VPX_LOG bytes and its vpx_ctl words, node/spv.tl's spv_m2 of SPV_M2 bytes and its two control words: shared mappings made once, never unmapped), n at most the ring's size or 8") @span(return, n) fn sf_ext(p: u64, n: u64) -> u64 { return p; }

// Starts (base != 0, after ovl_mirror_init) or stops logging: ring base of
// cap bytes, the shared length word w, the workers' words a, nw workers.
@total fn ovl_mirror(base: u64, cap: u64, w: u64, a: u64, nw: u64) -> u64 {
    if base != 0 && sf_mlbuf == 0 {
        return 0;
    }
    sf_ml = base;
    sf_mlcap = cap;
    sf_mlw = w;
    sf_mla = a;
    sf_mln = nw;
    sf_mlbad = 0;
    if base == 0 {
        sf_mlc = 0;
    }
    return 0;
}

@total fn ovl_mirror_bad() -> u64 { return sf_mlbad; }

// node/fpx.tl (the follower's persistent TL_PAR workers): on 1, every
// bk_state_commit of this process (never a child forked later) also logs the
// block's write set as op 5, number and records as ovl_dump's; a code or
// destroy in it cannot be carried (sf_mlbad).
var sf_mlc: u64;
var sf_mlpid: u64;
@span(d32, 32, par32, 32, src, wn) fn ovl_mirror_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 {
    return sf_ml_op(op, d32, par32, num, src, wn);
}
fn ovl_mirror_commits(on: u64) -> u64 {
    sf_mlc = on;
    sf_mlpid = nd_getpid();
    return 0;
}

// A changed code hash's code as a write set record at sf_mlbuf + w (kind
// 3: 8 kind, 32 code hash, 8 length, the code padded to 8), ahead of its
// account's record, so a contract deployed in the block reaches the
// workers' code tables (ovl_ws_apply); the new w, sf_mlbad when the code is
// not in the table or does not fit. The empty code needs no record.
@span(ch32, 32) fn sf_ml_code(ch32: u64, w: u64) -> u64 {
    if st_eq(ch32, bufaddr(st_keb), 32) == 1 {
        return w;
    }
    if st_ctab == 0 {
        exit(81);
    }
    let e = st_cent(st_probe_c(st_ctab, st_ccap, ch32));
    if e == 0 {
        sf_mlbad = 1;
        return w;
    }
    let ce = st_cr(e);
    let len = load64(ce + 40);
    if len > SF_MLBUF || w > SF_MLBUF {
        sf_mlbad = 1;
        return w;
    }
    let n8 = (len + 7) / 8 * 8;
    if SF_MLBUF - w < SF_WS_C + n8 {
        sf_mlbad = 1;
        return w;
    }
    let p = sf_mlat(w, SF_WS_C);
    store64(p, 3);
    st_cp32(p + 8, ch32);
    store64(p + 40, len);
    if n8 >= 8 {
        store64(sf_mlat(w + SF_WS_C + n8 - 8, 8), 0);
    }
    rlp_copy(sf_mlat(w + SF_WS_C, len), st_cbuf(load64(ce + 32), len), len);
    return w + SF_WS_C + n8;
}

// The open block's write set from its journal (each record's first entry
// holds its value before the block), changed values only, as op 5; a
// changed code hash carries its code (sf_ml_code).
@nondeterministic("logs the committed block's write set to the TL_PAR mirror and mempool streams only in the process that opened them (an inline getpid compare); the write set itself comes from the block") fn sf_ml_commit() -> u64 {
    let r1 = 0;
    if sf_ml != 0 && sf_mlc == 1 && sf_mlbad == 0 && syscall6(39, 0, 0, 0, 0, 0, 0) == sf_mlpid {
        r1 = 1;
    }
    let r2 = sf_m2on();
    // a block committed while an overlay is open is not the finalized
    // chain's: the mempool process cannot follow it
    if r2 == 1 && sf_open == 1 {
        sf_m2bad = 1;
        sf_m2why = 5;
        r2 = 0;
    }
    if r1 == 0 && r2 == 0 {
        return 0;
    }
    // sf_mlbad marks a write set that cannot be carried, for both streams
    let bad0 = sf_mlbad;
    sf_mlbad = 0;
    sf_ml_commit1();
    if sf_mlbad == 1 {
        if r2 == 1 {
            sf_m2bad = 1;
            sf_m2why = 2;
        }
        if r1 == 0 {
            sf_mlbad = bad0;
        }
        return 0;
    }
    if r1 == 0 {
        sf_mlbad = bad0;
    }
    let wn = sf_mlcw;
    if r1 == 1 {
        sf_ml_put1(5, bufaddr(sf_hb), bufaddr(sf_hb), st_number, sf_mlat(0, wn), wn);
    }
    if r2 == 1 {
        sf_m2_op(5, bufaddr(sf_hb), bufaddr(sf_hb), st_number, sf_mlat(0, wn), wn);
    }
    return 0;
}

var sf_mlcw: u64;             // sf_ml_commit1's write set length
fn sf_ml_commit1() -> u64 {
    let jn = st_jn;
    sf_set_epoch(jn);
    let w = 0;
    let j = 0;
    while j < jn fuel ST_J_CAP {
        let jr = st_jent(j);
        let e = load64(jr + 8);
        if sf_set_add(e) == 1 {
            if load64(jr) == 1 {
                let a = st_ar(e);
                if ((load64(jr + 24) >> 1) & 1) != (load64(a + ST_A_WIPED) & 1) {
                    sf_mlbad = 1;
                    return 0;
                }
                let chg = 0;
                if st_eq(jr + 64, a + ST_A_CH, 32) == 0 {
                    chg = 1;
                    w = sf_ml_code(a + ST_A_CH, w);
                    if sf_mlbad == 1 {
                        return 0;
                    }
                }
                let same = 0;
                if chg == 0 && load64(jr + 16) == load64(a + ST_A_NONCE) && (load64(jr + 24) & 1) == load64(a + ST_A_EXISTS) {
                    if st_eq(jr + 32, a + ST_A_BAL, 32) == 1 && st_eq(jr + 96, a + ST_A_CC, 32) == 1 {
                        same = 1;
                    }
                }
                if same == 0 {
                    if w > SF_MLBUF - SF_WS_A {
                        sf_mlbad = 1;
                        return 0;
                    }
                    sf_ws_acct(sf_mlat(w, SF_WS_A), a, load64(a + ST_A_NONCE), load64(a + ST_A_EXISTS), a + ST_A_BAL, a + ST_A_CH, a + ST_A_CC);
                    w = w + SF_WS_A;
                }
            } else {
                let s = st_sr(e);
                if st_eq(jr + 32, s + ST_S_VAL, 32) == 0 {
                    if w > SF_MLBUF - SF_WS_S {
                        sf_mlbad = 1;
                        return 0;
                    }
                    sf_ws_slot(sf_mlat(w, SF_WS_S), s, s + ST_S_VAL);
                    w = w + SF_WS_S;
                }
            }
        }
        j = j + 1;
    }
    sf_mlcw = w;
    return 0;
}

// n bytes at src into the ring (base, cap bytes) at position p.
@span(src, n) fn sf_ring_put(base: u64, cap: u64, p: u64, src: u64, n: u64) -> u64 {
    if base == 0 || cap == 0 {
        return 0;
    }
    let ring = sf_ext(base, cap);
    let o = p % cap;
    let a = n;
    if o < cap && a > cap - o {
        a = cap - o;
    }
    rlp_copy_from(ring, cap, o, src, n, 0, a);
    if a < n {
        rlp_copy_from(ring, cap, 0, src, n, a, n - a);
    }
    return 0;
}

// Logs an operation with wn payload bytes at src; 1 logged.
@span(d32, 32, par32, 32, src, wn) fn sf_ml_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 {
    if sf_ml == 0 {
        return 0;
    }
    return sf_ml_put1(op, d32, par32, num, src, wn);
}

// The entry's header (SF_MLE bytes at sf_mlhb).
@span(d32, 32, par32, 32) fn sf_ml_hdr(len: Len, op: u64, d32: u64, par32: u64, num: BlockNum) -> u64 {
    let h = bufaddr(sf_mlhb);
    store64(h, len);
    store64(h + 8, op);
    st_cp32(h + 16, d32);
    st_cp32(h + 48, par32);
    store64(h + 80, num);
    return h;
}

@span(d32, 32, par32, 32, src, wn) fn sf_ml_put1(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 {
    if sf_mlbad == 1 {
        return 0;
    }
    let wp = sf_ext(sf_mlw, 8);
    let w = load64(wp);
    let lo = w;
    let nw = sf_mln;
    if nw > 64 {
        exit(95);
    }
    let i = 0;
    while i < nw fuel 64 {
        let x = load64(sf_ext(wadd(sf_mla, 8 * i), 8));
        if x < lo {
            lo = x;
        }
        i = i + 1;
    }
    let len = SF_MLE + wn;
    if wadd(wsub(w, lo), len) > sf_mlcap {
        sf_mlbad = 1;                // the workers are that far behind
        return 0;
    }
    sf_ml_hdr(len, op, d32, par32, num);
    sf_ring_put(sf_ml, sf_mlcap, w, bufaddr(sf_mlhb), SF_MLE);
    if wn > 0 {
        sf_ring_put(sf_ml, sf_mlcap, wadd(w, SF_MLE), src, wn);
    }
    store64(wp, wadd(w, len));
    return 1;
}

// ---- the mempool process's stream (node/val_rpc.tl spv_*, TL_SPLITVAL) ----
// The same seal, commit and drop entries as the mirror's, every
// bk_state_commit's write set as op 5 (as node/fpx.tl's), and what
// ovl_mirror2_op adds (spv's committed blocks), to one more ring with one
// reader: the mempool process, which replays them over its own copy of the
// state as a TL_PAR worker does, so its RPC and pool read the committed
// head the validator has. Logged by process sf_m2pid only (never a child
// it forks). sf_m2bad = 1 once an entry could not be logged (a code
// change, or the reader that far behind): the reader is forked again.
var sf_m2: u64;
var sf_m2cap: u64;
var sf_m2w: u64;
var sf_m2a: u64;
var sf_m2bad: u64;
var sf_m2pid: u64;
var sf_m2n: u64;              // entries logged
var sf_m2why: u64;            // which check set sf_m2bad
@total fn ovl_mirror2(base: u64, cap: u64, w: u64, a: u64) -> u64 {
    if base != 0 && sf_mlbuf == 0 {
        return 0;
    }
    sf_m2 = base;
    sf_m2cap = cap;
    sf_m2w = w;
    sf_m2a = a;
    sf_m2bad = 0;
    sf_m2pid = nd_getpid();
    return 0;
}

@total fn ovl_mirror2_bad() -> u64 { return sf_m2bad + 2 * sf_m2why; }
@total fn ovl_mirror2_n() -> u64 { return sf_m2n; }

@nondeterministic("whether the mempool stream is on in this process: an inline getpid compare, so a forked child never writes the parent's stream") @total fn sf_m2on() -> u64 {
    if sf_m2 == 0 || sf_m2bad == 1 {
        return 0;
    }
    if syscall6(39, 0, 0, 0, 0, 0, 0) != sf_m2pid {
        return 0;
    }
    return 1;
}

@span(d32, 32, par32, 32, src, wn) fn ovl_mirror2_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 {
    if sf_m2on() == 0 {
        return 0;
    }
    return sf_m2_op(op, d32, par32, num, src, wn);
}

// Overlay o's records (their values after its block) as a commit's write
// set on the stream, with any code its accounts changed to (sf_ml_code).
@pre(o < SF_OV_MAX) fn sf_m2_ovl(o: u64) -> u64 {
    let bad0 = sf_mlbad;
    sf_mlbad = 0;
    let n = sf_ov_rn[o];
    let rs = sf_ov_rs[o];
    if n > SF_RECS {
        exit(92);
    }
    let w = 0;
    let k = 0;
    while k < n fuel SF_RECS {
        let r = sf_rec(wadd(rs, k));
        let e = load64(r + 8);
        if load64(r) == 1 {
            if st_eq(r + 64, r + 176, 32) == 0 {
                w = sf_ml_code(r + 176, w);
            }
            if sf_mlbad == 1 || w > SF_MLBUF - SF_WS_A {
                sf_mlbad = 1;
                break;
            }
            sf_ws_acct(sf_mlat(w, SF_WS_A), st_ar(e), load64(r + 128), load64(r + 136), r + 144, r + 176, r + 208);
            w = w + SF_WS_A;
        } else {
            if w > SF_MLBUF - SF_WS_S {
                sf_mlbad = 1;
                break;
            }
            sf_ws_slot(sf_mlat(w, SF_WS_S), st_sr(e), r + 144);
            w = w + SF_WS_S;
        }
        k = k + 1;
    }
    let bad = sf_mlbad;
    sf_mlbad = bad0;
    if bad == 1 {
        sf_m2bad = 1;
        sf_m2why = 4;
        return 0;
    }
    let d = sf_dig(o);
    let wn = w;
    return sf_m2_op(5, d, d, sf_ov_num[o], sf_mlat(0, wn), wn);
}

@span(d32, 32, par32, 32, src, wn) fn sf_m2_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 {
    if sf_m2bad == 1 {
        return 0;
    }
    let wp = sf_ext(sf_m2w, 8);
    let w = load64(wp);
    let lo = load64(sf_ext(sf_m2a, 8));
    let len = SF_MLE + ((wn + 7) & 18446744073709551608);
    if wadd(wsub(w, lo), len) > sf_m2cap {
        sf_m2bad = 1;
        sf_m2why = 3;
        return 0;
    }
    sf_ml_hdr(len, op, d32, par32, num);
    sf_ring_put(sf_m2, sf_m2cap, w, bufaddr(sf_mlhb), SF_MLE);
    if wn > 0 {
        sf_ring_put(sf_m2, sf_m2cap, wadd(w, SF_MLE), src, wn);
    }
    store64(wp, wadd(w, len));
    sf_m2n = wadd(sf_m2n, 1);
    return 1;
}

// Stats for reports.
@total fn sf_stats_records() -> u64 { return sf_pn; }
@total fn sf_stats_applied() -> u64 { return sf_applied; }
// ---- state-bloat dump (node input "F <path>": node/val_glue.tl) ----------
// Genesis semantics, as the Rust reference (tempo init-from-binary-dump,
// crates/state-bloat/src/import.rs) and zempo (src/sync/bloat/import.zig):
// the dump's slots go into the genesis state before block 1, but the
// genesis header stays. Block 0 keeps the alloc-only state root (its header,
// hash and the E line's synthesized block 0 are the genesis file's), and
// block 1 is built and verified on the bloated state (alloc + dump).
//
// So block 1's parent root (block 0's header root) differs from the root
// of the state it executes on. The alias makes that explicit: the first
// prestate_bloat_begin seals the alloc and keeps its root (sf_al_fb, the
// root block 0's header carries); the seal of the genesis load
// (prestate_reset) keeps the bloated root (sf_al_tb). state_begin_block
// then reads a parent root equal to sf_al_fb, for block 1 only, as
// sf_al_tb (sf_parent_root): every parent root check (the import's, the
// voter's stacked blocks, the proposer's and verifier's paths all go
// through state_begin_block) compares the in-memory state with the bloated
// root there and with the plain parent root everywhere else. Without a
// dump the alias is off and nothing changes. state_genesis_root gives the
// root block 0's header must carry (node/val_glue.tl vg_gen_synth).
//
// Loader entry points (also for other genesis state formats, e.g.
// node/store_load.tl), between the genesis A/S lines and the first block:
//   prestate_bloat_begin()   0, or 1 when the genesis load is sealed already;
//                            once: seals the alloc, keeps its root
//   prestate_bloat_slot(addr20, key32, hkey32, val32)
//                            the slot key32 (keccak hkey32) of genesis account
//                            addr20 merged with the alloc: a slot the alloc
//                            (or an earlier dump entry) also sets keeps the
//                            greater value (big-endian, as the reference's
//                            ETL merge, which keeps the last of entries
//                            sorted by (key, value) across its 200 MiB
//                            spill files, as in every harness dump; within
//                            one buffer, a dump under ~100 MB, reth-etl's
//                            unstable sort leaves the winner undefined,
//                            which zempo and this follow as greater). 0 ok; SbErr.Acct when
//                            addr20 is no genesis account (the reference's
//                            "state bloat references account ... that is
//                            missing from genesis"); SbErr.Full when the slot
//                            slab is full (size it with the node input's L
//                            line). A zero value is skipped, as the
//                            reference's import skips it
// prestate_account / prestate_slot (above) overwrite instead.
enum SbErr {
    Open = 1,
    Read,
    Trunc,
    Magic,
    Version,
    Flags,
    Emptyblk,
    Empty,
    Acct,
    Full,
    Sealed,
    Format,     // not a state-bloat dump (node/val_glue.tl dispatch)
}
var sf_al_on: u64;            // 1: a dump was loaded, the alias is on
var sf_al_sealed: u64;        // 1: sf_al_tb set
var sf_al_fb: [u8; 32];       // the alloc-only root (block 0's header)
var sf_al_tb: [u8; 32];       // the bloated root (block 1's parent state)
var sf_bl_n: u64;             // dump entries read (stats)

// parent_root32 as the state block number must start from (the alias).
@span(parent_root32, 32, return, 32) fn sf_parent_root(number: BlockNum, parent_root32: StateRoot) -> u64 {
    if parent_root32 != 0 && number == 1 && sf_al_sealed == 1 && st_eq(parent_root32, bufaddr(sf_al_fb), 32) == 1 {
        return bufaddr(sf_al_tb);
    }
    return parent_root32;
}

// The state root block 0's header carries: the alloc-only root when a dump
// was loaded, else the state's.
@span(out32, 32) fn state_genesis_root(out32: u64) -> u64 {
    if sf_al_on == 1 {
        st_cp32(out32, bufaddr(sf_al_fb));
        return IfRes.Ok;
    }
    return state_root(out32);
}

// Keeps the bloated root once the genesis load is sealed (prestate_reset).
var sf_bl_seal: u64;          // ms the genesis load's seal took (stats)
fn sf_al_seal() -> u64 {
    if sf_al_on == 1 && sf_al_sealed == 0 {
        state_root(bufaddr(sf_al_tb));
        sf_al_sealed = 1;
    }
    return 0;
}

// CLOCK_MONOTONIC in ms.
var sf_tsb: [u8; 16];
// the world seam: thin syscall wrappers a simulation world replaces
world state_full_os { clock: sf_ms; disk: sf_bl_read, sf_sys_open, sf_sys_stat, sf_unmap; }
fn sf_ms() -> Millis {
    let ts = bufaddr(sf_tsb);
    syscall6(228, 1, ts, 0, 0, 0, 0);
    return wadd(wmul(load64(ts), 1000), load64(ts + 8) / 1000000);
}

fn prestate_bloat_begin() -> u64 {
    sf_init();
    if sf_gen == 0 {
        return 1;
    }
    if sf_al_on == 0 {
        // the alloc-only root: the tries over the alloc (small); the seal
        // of the whole load rebuilds them over alloc + dump
        st_load_done(0);
        state_root(bufaddr(sf_al_fb));
        sf_al_on = 1;
    }
    return 0;
}

// 1 when big-endian a > b (32 bytes).
@span(a, 32, b, 32) fn sf_gt32(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x != y {
            if x > y {
                return 1;
            }
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

@span(a, ST_A_SIZE, key32, 32, hkey32, 32, val32, 32) fn sf_bl_slot_rec(a: u64, key32: u64, hkey32: u64, val32: u64) -> u64 {
    let k = st_skey(a, key32);
    let c = st_sfind(k, 1);
    let e = load64(c);
    if e != 0 {
        let old = st_sr(e);
        if sf_gt32(val32, old + ST_S_VAL) == 1 {
            st_cp32(old + ST_S_VAL, val32);
        }
        return 0;
    }
    let ne = st_snew(a, key32, c);
    if ne == ST_FULL {
        return SbErr.Full;
    }
    let s = st_sr(ne);
    st_cp32(s + ST_S_HSLOT, hkey32);
    st_cp32(s + ST_S_VAL, val32);
    return 0;
}

@span(addr20, 20, key32, 32, hkey32, 32, val32, 32) fn prestate_bloat_slot(addr20: u64, key32: u64, hkey32: u64, val32: u64) -> u64 {
    if sf_gen == 0 {
        return SbErr.Sealed;
    }
    let a = st_aget(addr20);
    if a == 0 {
        return SbErr.Acct;
    }
    let ar = st_ar(a);
    if load64(ar + ST_A_EXISTS) == 0 {
        return SbErr.Acct;
    }
    sf_bl_n = wadd(sf_bl_n, 1);
    if st_is_zero32(val32) == 1 {
        return 0;
    }
    return sf_bl_slot_rec(ar, key32, hkey32, val32);
}

// The dump reader: n bytes from fd into p, as many as there are; the bytes
// read, or SF_NONE on a read error.
@span(p, n) fn sf_bl_read(fd: u64, p: u64, n: u64) -> u64 {
    let got = 0;
    let it = 0;
    while got < n && it < SF_ITER fuel SF_ITER {
        it = it + 1;
        let r = syscall6(0, fd, p + got, n - got, 0, 0, 0);
        if r == wsub(0, 4) {
            continue;
        }
        if slt(r, 0) == 1 {
            return SF_NONE;
        }
        if r == 0 {
            break;
        }
        got = wadd(got, r);
    }
    return got;
}

// open(2) O_RDONLY, stat(2) and munmap(2) for the genesis state files.
@trusted("open(2) O_RDONLY of the caller's NUL-terminated path (a raw syscall: the kernel reads the path and fails on a bad pointer)") fn sf_sys_open(path: u64) -> u64 { return syscall6(2, path, 0, 0, 0, 0, 0); }
var sf_stb: [u8; 256];
@trusted("stat(2) of the caller's NUL-terminated path into the 256-byte sf_stb (struct stat is 144 bytes; the kernel reads the path and fails on a bad pointer)") fn sf_sys_stat(path: u64) -> u64 { return syscall6(4, path, bufaddr(sf_stb), 0, 0, 0, 0); }
@trusted("munmap(2) of the n bytes at p that the caller mapped and drops after (prestate_bloat_file's mmap(n), node/snap.tl's sn_map_ro(fd, n))") fn sf_unmap(p: u64, n: u64) -> u64 { return syscall6(11, p, n, 0, 0, 0, 0); }

@span(p, 8) fn sf_be64(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

const SF_BL_CHUNK = 65536;    // pairs per read (4 MiB)
const SF_BL_BUF = 4194368;    // 64 * SF_BL_CHUNK + 64: the pairs, then a header
const SF_BL_IDX = 1572864;    // 24 * SF_BL_CHUNK: sources, lengths, digests
const SF_BL_HK = 2097152;     // 32 * SF_BL_CHUNK: the slots' keccaks
var sf_bl_magic: [u8; 8] = "TEMPOSB";

// Loads the state-bloat dump v1 at path (NUL-terminated) into the genesis
// state: blocks of a 40-byte header ("TEMPOSB\0", version u16 BE = 1,
// flags u16 = 0, account 20 bytes, pairs u64 BE > 0) and pairs x (slot 32,
// value 32 BE); at least one block. Rejects what the reference rejects
// (zempo src/sync/bloat/dump.zig): a short header or pair (SbErr.Trunc), bad
// magic, version or flags, a block of 0 pairs, an empty file; then an
// account that is no genesis account. 0, or an SbErr; on an error the
// caller stops the node (the state is partly loaded).
@nondeterministic("loads the genesis state-bloat dump from its file and closes the fd inline: the loaded state depends only on the file's bytes") fn prestate_bloat_file(path: u64) -> u64 {
    if prestate_bloat_begin() != 0 {
        return SbErr.Sealed;
    }
    let fd = sf_sys_open(path);
    if slt(fd, 0) == 1 {
        return SbErr.Open;
    }
    let buf = nd_mmap(SF_BL_BUF);
    let src = nd_mmap(SF_BL_IDX);
    let lens = src + 8 * SF_BL_CHUNK;
    let dst = lens + 8 * SF_BL_CHUNK;
    let hk = nd_mmap(SF_BL_HK);
    let h = buf + 64 * SF_BL_CHUNK;
    let err = 0;
    let blocks = 0;
    let it = 0;
    while err == 0 && it < SF_ITER fuel SF_ITER {
        it = it + 1;
        let g = sf_bl_read(fd, h, 40);
        if g == SF_NONE {
            err = SbErr.Read;
            break;
        }
        if g == 0 {
            if blocks == 0 {
                err = SbErr.Empty;
            }
            break;
        }
        if g < 40 {
            err = SbErr.Trunc;
            break;
        }
        if st_eq(h, bufaddr(sf_bl_magic), 8) == 0 {
            err = SbErr.Magic;
            break;
        }
        if load8(h + 8) != 0 || load8(h + 9) != 1 {
            err = SbErr.Version;
            break;
        }
        if load8(h + 10) != 0 || load8(h + 11) != 0 {
            err = SbErr.Flags;
            break;
        }
        let pairs = sf_be64(h + 32);
        if pairs == 0 {
            err = SbErr.Emptyblk;
            break;
        }
        blocks = wadd(blocks, 1);
        let a = st_aget(h + 12);
        if a == 0 {
            err = SbErr.Acct;
            break;
        }
        let ar = st_ar(a);
        if load64(ar + ST_A_EXISTS) == 0 {
            err = SbErr.Acct;
            break;
        }
        let left = pairs;
        let jt = 0;
        while left > 0 && err == 0 && jt < SF_ITER fuel SF_ITER {
            jt = jt + 1;
            let m = left;
            if m > SF_BL_CHUNK {
                m = SF_BL_CHUNK;
            }
            let got = sf_bl_read(fd, buf, 64 * m);
            if got == SF_NONE {
                err = SbErr.Read;
                break;
            }
            if got != 64 * m {
                err = SbErr.Trunc;
                break;
            }
            let q = 0;
            while q < m fuel SF_BL_CHUNK {
                store64(src + 8 * q, buf + 64 * q);
                store64(lens + 8 * q, 32);
                store64(dst + 8 * q, hk + 32 * q);
                q = q + 1;
            }
            keccak256_many(m, src, lens, dst);
            q = 0;
            while q < m fuel SF_BL_CHUNK {
                // zero values are skipped, as the reference's import does
                if st_is_zero32(buf + 64 * q + 32) == 0 {
                    let r = sf_bl_slot_rec(ar, buf + 64 * q, hk + 32 * q, buf + 64 * q + 32);
                    if r != 0 {
                        err = r;
                        break;
                    }
                }
                q = q + 1;
            }
            sf_bl_n = wadd(sf_bl_n, m);
            left = wsub(left, m);
        }
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    sf_unmap(buf, SF_BL_BUF);
    sf_unmap(src, SF_BL_IDX);
    sf_unmap(hk, SF_BL_HK);
    return err;
}

// Sizing for a state dump (node/val_glue.tl, before the first genesis
// line): the state tables and the trie node pool grow with the dump's
// entries. bytes: the dump files' total size (64 bytes an entry and less
// headers, so at most bytes / 64 slots). Explicit sizes (the node input's
// L line, prestate_config) win; 0 keeps a default.
const SF_BL_POOL_SLOT = 512;      // trie pool bytes reserved per slot (virtual)
var sf_cfg_set: u64;
@total fn prestate_config(accounts: u64, slots: u64, codes: u64, code_bytes: u64, pool: u64) -> u64 {
    st_config(accounts, slots, codes, code_bytes);
    if pool != 0 {
        mm_set_pool(pool);
    }
    sf_cfg_set = 1;
    return 0;
}
@halts("unreviewed") fn prestate_bloat_presize(bytes: u64) -> u64 {
    if sf_cfg_set == 1 || bytes == 0 {
        return 0;
    }
    if bytes > 1152921504606846976 { exit(99); }   // state files' bytes, far below 2^60
    let slots = 16777216 + bytes / 64 + bytes / 640;
    let pool = 8589934592 + SF_BL_POOL_SLOT * (bytes / 64);
    st_config(0, slots, 0, 0);
    mm_set_pool(pool);
    return 0;
}

// The size of the file at path (NUL-terminated), 0 when there is none.
fn sf_file_size(path: u64) -> u64 {
    if slt(sf_sys_stat(path), 0) == 1 {
        return 0;
    }
    return load64(bufaddr(sf_stb) + 48);
}

// A genesis state file (the node input's F line): a state-bloat dump v1
// (magic "TEMPOSB\0", prestate_bloat_file), else node/store_load.tl's
// format (sb_store_load: 0 ok, else its own error code, SbErr.Format from
// the stub when the build has no store_load.tl). Either way block 0 keeps
// the alloc-only root (the alias above). 0, or the error.
@nondeterministic("opens the genesis state file to read its magic, closes the fd inline, and loads it by its format: depends only on the file's bytes") fn prestate_load_file(path: u64) -> u64 {
    let fd = sf_sys_open(path);
    if slt(fd, 0) == 1 {
        return SbErr.Open;
    }
    let m = bufaddr(sf_tb) + 192;
    let g = sf_bl_read(fd, m, 8);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    let dump = 0;
    if g == 8 && st_eq(m, bufaddr(sf_bl_magic), 8) == 1 {
        dump = 1;
    }
    if dump == 1 {
        return prestate_bloat_file(path);
    }
    if prestate_bloat_begin() != 0 {
        return SbErr.Sealed;
    }
    return sb_store_load(path);
}

@total fn sf_bl_root() -> u64 {
    if sf_al_sealed == 0 {
        return 0;
    }
    return bufaddr(sf_al_tb);
}


unitless sf_mlat.off "an offset in the write-set scratch, kept u64: callers pass 0 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
