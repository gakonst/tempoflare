// state_disk3_r3.tl: STATE_FILES=disk3's roots through W2's streaming root
// engine (store/r3.tl, docs/engine/r3.md) instead of v2_root_pending, prefix
// d3s_ (docs/engine/disk3.md section 4). On by default (TL_D3_R3=0 turns it off); with TL_D3_R3=0
// every wrapper below is the store/v3_rt.tl call it wraps and
// node/state_disk3.tl roots through v2 (with its kept layers) as before.
//
// r3 holds one state; this file keeps it equal to the record table's state
// at r3's POSITION (d3s_p: the overlay slots from the committed head to
// d3s_top, the open block included), and moves that position to the
// node's current one (d3_top) before every write it streams and every root:
//   - a write in the open block (the d3s_aput / d3s_sput / d3s_akill
//     wrappers) streams the key's new visible value at once (hashed keys
//     from the table's caches: v3t_ahk, v3t_shs; an account as r3_acct of
//     its fields, an absent one as r3_delacct; a destroy as r3_delacct),
//     so the workers apply and hash while the block executes;
//   - a move (ovl_open on another parent, a seal and a new block, home):
//     d3s_sync streams the visible value at the new position of every key
//     the slots off the common prefix wrote, accounts first (a wipe in the
//     new slots as r3_delacct then r3_acct), then slots; tries are
//     canonical, so the order of keys does not matter;
//   - a revert (d3s_revert), an abort (d3s_abort): the keys the undone
//     writes named (the journal's records from the checkpoint, the open
//     slot's lists) are captured before the table forgets them and streamed
//     at their restored values after;
//   - a drop (d3s_drop) of a slot on the current path positions the table
//     at its parent first, so the sync sees the dropped slots' lists; a
//     commit (d3s_commit1) of r3's bottom slot only shortens d3s_p (its
//     writes are the store's now, the state is the same), another fork's
//     syncs to it first;
//   - a wipe undone (a destroy's slot dropped or reverted): r3 forgot the
//     account's storage at the wipe, so the account is rebuilt: r3_delacct,
//     r3_acct, every committed slot from the store (v2_slots_iter, by hashed
//     key) when no visible wipe hides them, then every slot of the account
//     the current path wrote, at its visible value (d3s_rebuild).
// d3_close's root is then "close and wait" (d3s_root). At store open the
// store switches to given roots (store/v2_wal.tl v2_given_begin: every
// layer merged, so v2's summaries are the pages' state, and v2 roots
// nothing on the block path any more); r3's workers fork over
// store/v3_r3p.tl, the provider over the pages alone, each on a
// generation-only reader epoch reserved here. Every TL_D3_R3_EPOCH
// finalizations (default 256; at an adoption with few layers left, or past
// twice that) r3 restarts over the pages as they are then, the finalized
// layers above them streamed first (v3p_catchup), so the pinned pages go
// back to the store (docs/engine/r3.md: no eviction yet).
// Finalization takes r3's root: a sealed slot whose close was r3's last,
// over the kept chain and without a destroy, is staged and kept at its seal
// with r3's storage roots of the accounts it changed (d3s_keep: r3_sroot_get
// into v2g_sroot, v2_keep_given) and finalized from the kept layer (no
// root); any other slot is finalized from staging (d3s_fin): r3 closed at
// the head and then at the slot, so the second close's export names every
// account the slot changed, its root checked against the one the slot was
// sealed with (exit 73), then v2_finalize_given. v2 checks the given roots
// itself at every merge (the merged state's root, exit 116) and at every
// recovery (the WAL replays with v2's roots).
// Knobs: TL_D3_R3 (1, the default: r3; 0: v2's roots), TL_D3_R3_W (workers, 0: inline in this process;
// default 4), TL_D3_R3_FLUSH (writes per worker between hash-ahead passes,
// default 4096; 0: hash only at the close), TL_D3_R3_EPOCH, TL_D3_R3_STATS (an r3: line
// of root timings every N roots), TL_D3_R3_WARM (the warm-up's wait at open in
// ms, default 30000; 0: no warm-up; d3s_warm), TL_D3_WARM_BG (1: the open
// posts the warm-up and goes on; default 0).
// Exits: 74 an r3 call failed (a worker died or halted), 73 a root r3 gave
// differs from v2's for the same finalized block, 95 the capture is full.

@deterministic;

const D3S_CAP = 16777216;          // captured entries (an abort's or a revert's)
const D3S_SLOT = 9223372036854775808; // bit 63: a slot entry
const D3S_RB = 4611686018427387904;   // bit 62: an account to rebuild
const D3S_E = 4611686018427387903;    // the entry
// r3_prod's sites: which of this file's functions streamed (its exit 100
// message names one when a process other than r3's producer gets there)
enum D3sProd {
    Acct = 1,              // d3s_acct_e
    Slot,              // d3s_slot_e
    Rebuild,           // d3s_rebuild
    Sync,              // d3s_acct_sync
    Close,             // d3s_post
    Stop,              // d3s_stop
    Warm = 8,              // d3s_warm
    Xcatch,            // d3s_xcatch
    Evict,             // d3s_evict
}

var d3s_on: u64;
var d3s_up: u64;                   // 1: r3 runs and roots
var d3s_nw: u64;
var d3s_inl: u64;
var d3s_flush: u64;
var d3s_epoch: Len;
var d3s_fins: u64;                 // finalizations since r3 (re)started
var d3s_bn: R3Close;                   // r3's next close
var d3s_top: u64;                  // r3's position: its top slot (V3T_NONE: the head)
var d3s_p: [u64; 1040];            // the path to it, oldest first
@range(1041) var d3s_np: u64;
var d3s_c: [u64; 1040];            // the current path (d3s_sync's scratch)
@range(1041) var d3s_nc: u64;
var d3s_cap: [u64; 16777216];
@range(16777217) var d3s_ncap: u64;
var d3s_b: [u8; 112];
var d3s_v: [u8; 32];
var d3s_k: [u8; 32];
var d3s_hs: [u8; 32];
var d3s_rt: [u8; 32];
var d3s_k_on: [u8; 16] = "TL_D3_R3=";
var d3s_k_w: [u8; 16] = "TL_D3_R3_W=";
var d3s_k_fl: [u8; 16] = "TL_D3_R3_FLUSH=";
var d3s_k_ep: [u8; 16] = "TL_D3_R3_EPOCH=";
// Under the stager r3 restarts once a worker's resident tries pass
// TL_D3_R3_MIB MiB (default 1536; 0: never): the stager forks the new
// workers (d3s_xrestart; docs/engine/r3_bound.md).
var d3s_k_mib: [u8; 16] = "TL_D3_R3_MIB=";
var d3s_mib: u64;
var d3s_k_xu: [u8; 16] = "TL_D3_R3_XU=";
// r3's eviction under the stager (d3s_evict): TL_D3_R3_EVICT=K the idle
// closes (0, the default: off), TL_D3_R3_EVALL=1 (tests) at every new
// generation rather than past three quarters of the budget,
// TL_D3_R3_EVCAN=1 (tests) the canary: the newest close named instead of
// the generation's block's, so a trie written after the view is freed
var d3s_evk: u64;
var d3s_evall: u64;
var d3s_evcan: u64;
var d3s_evgen: u64;                // the generation + 1 of the last eviction
var d3s_n_evict: u64;              // evictions asked
var d3s_k_evk: [u8; 16] = "TL_D3_R3_EVICT=";
var d3s_k_eva: [u8; 16] = "TL_D3_R3_EVALL=";
var d3s_m_ev0: [u8; 32] = "state_disk3: r3 evictions ";
var d3s_m_ev1: [u8; 8] = " tries ";
var d3s_m_ev2: [u8; 16] = " refused ";
var d3s_m_ev3: [u8; 24] = "state_disk3: r3 evict ";
var d3s_xu: u64;                   // tests: the budget in live units instead (0: TL_D3_R3_MIB's)
var d3s_n_xrest: u64;              // restarts forked by the stager
var d3s_n_xdefer: u64;             // idles past the budget whose restart waited (xe's seam: node/state_disk3_xe.tl d3e_xrs)
var d3s_n_xcatch: u64;             // records the catch-ups streamed
var d3s_xo: [u8; 192];             // a catch-up op
var d3s_xh: [u8; 128];             // its entry's header
var d3s_k_st: [u8; 16] = "TL_D3_R3_STATS=";
var d3s_k_wm: [u8; 16] = "TL_D3_R3_WARM=";
var d3s_wm: u64;                   // the warm-up: 0 off, else ms the store's open waits for it (TL_D3_R3_WARM)
var d3s_wo: [u8; 32];              // the Nonce precompile's hashed address
var d3s_wok: u64;                  // stats: 1 the open's warm-up finished in time
var d3s_k_wbg: [u8; 16] = "TL_D3_WARM_BG=";
var d3s_wbg: u64;                  // 1: the open posts the warm-up and does not wait (TL_D3_WARM_BG)
var d3s_wpend: u64;                // 1: a background warm-up not seen done yet (d3s_warm_poll)
var d3s_wt0: u64;                  // when it was posted (ns)
var d3s_m_wbg: [u8; 48] = "state_disk3: r3 warm-up in the background\n";
var d3s_m_wbd: [u8; 48] = "state_disk3: r3 warm-up done (background) ms ";
var d3s_m_wm: [u8; 40] = "state_disk3: r3 warm-up done ms ";
var d3s_m_on: [u8; 40] = "state_disk3: r3 roots, workers ";
var d3s_m_mib: [u8; 24] = " restart MiB a worker ";
var d3s_m_err: [u8; 40] = "\nstate_disk3: r3 failed, error ";
var d3s_m_fin: [u8; 64] = "\nstate_disk3: r3's root differs from the sealed one at block ";
// counters
var d3s_n_roots: Len;
var d3s_n_live: u64;
var d3s_n_sync: u64;
var d3s_n_skeys: u64;
var d3s_n_rebuild: u64;
var d3s_n_restart: u64;
var d3s_n_fin: u64;
var d3s_n_keep: u64;
var d3s_n_krefused: u64;
var d3s_ns: u64;
var d3s_srs: [u8; 75497472];       // storage roots for v2 (V2G_SRCAP records of V2G_SRE bytes: r3_sroot_get's layout)
var d3s_ctop: u64;                 // the position at r3's last close (d3_top then)
var d3s_cbn: R3Close;                  // that close's number
var d3s_m_sr: [u8; 80] = "\nstate_disk3: r3's storage roots disagree with the store at block ";

// The number after key (kn bytes, its '=' included) in the environment
// d3_env_read left in d3_envb (n bytes), else def. A kn that does not end
// the key at its '=' (past 16 bytes, or a miscount) halts (exit 99) rather
// than read the knob as unset.
@span(key, 16) fn d3s_env(key: u64, kn: u64, n: u64, def: u64) -> u64 {
    if kn > 16 || kn == 0 {
        exit(99);
        return def;
    }
    if load8(key + kn - 1) != '=' {
        exit(99);
        return def;
    }
    if n > D3_ENVB {
        return def;
    }
    let i = 0;
    let prev = 0;
    while i < n && i < D3_ENVB fuel 131073 {
        if prev == 0 {
            let k = 0;
            let ok = 1;
            while k < kn && k < 16 && ok == 1 fuel 16 {
                let q = i + k;
                if q >= n || q >= D3_ENVB || d3_envb[q] != load8(key + k) {
                    ok = 0;
                }
                k = k + 1;
            }
            if ok == 1 {
                let v = 0;
                let got = 0;
                let q2 = i + kn;
                let it = 0;
                while it < 10 fuel 10 {
                    it = it + 1;
                    if q2 >= n || q2 >= D3_ENVB || v > 100000000 {
                        break;
                    }
                    let c = d3_envb[q2];
                    if c < '0' || c > '9' {
                        break;
                    }
                    v = v * 10 + (c - '0');
                    got = 1;
                    q2 = q2 + 1;
                }
                if got == 1 {
                    return v;
                }
                return def;
            }
        }
        prev = d3_envb[i];
        i = i + 1;
    }
    return def;
}

@halts("halt primitive: stops the process") fn d3s_fail(e: u64) -> ! {
    flush();
    d3_say(bufaddr(d3s_m_err), 40);
    put_num(e);
    d3x_diag();
    put(10);
    flush();
    exit(74);
    return 0;
}

// The workers' reader epochs reserved (they fork with the store as it is),
// r3's position the committed head: what r3 needs before its workers fork.
fn d3s_pins() -> u64 {
    v2_abort();
    let r = d3s_nw;
    let inl = 0;
    if r == 0 {
        r = 1;
        inl = 1;
    }
    d3s_inl = inl;
    let w = 0;
    while w < 16 fuel 16 {
        v3p_slot[w] = 0;
        if inl == 0 && w < r {
            // the provider reads the pages alone: no delta layer is pinned
            v3p_slot[w] = v2e_reserve_gen();
        }
        w = w + 1;
    }
    d3s_np = 0;
    d3s_top = V3T_NONE;
    d3s_fins = 0;
    d3s_loads = v2g_stat(11);
    return r;
}

// The warm-up (store/r3.tl r3_warm): r3's workers reveal and hash the
// Nonce precompile's storage trie (the expiring-nonce ring and seen set,
// whose writes land at random over millions of slots, so every bucket is
// touched within a few blocks) in their idle time after every start. At the
// store's open the node waits for it, at most d3s_wm ms, so the first
// blocks do not pay for it; after a restart between blocks it runs alongside
// them. TL_D3_R3_WARM=0 turns it off.
fn d3s_warm(wait: u64) -> u64 {
    if d3s_wm == 0 || d3s_inl == 1 {
        return 0;
    }
    st_keccak256(bufaddr(d3h_naddr), 20, bufaddr(d3s_wo));
    r3_warm(r3_prod(D3sProd.Warm), bufaddr(d3s_wo));
    if wait == 1 && d3s_wbg == 1 {
        // TL_D3_WARM_BG=1: the open goes on; the workers warm in their
        // idle time between records (it never touches the root block, so
        // the first closes need not wait for it) and d3s_warm_poll says when
        // it finished
        d3s_wt0 = r3s_now();
        d3s_wpend = 1;
        d3_say(bufaddr(d3s_m_wbg), 42);
        flush();
        return 0;
    }
    if wait == 1 {
        let t0 = r3s_now();
        d3s_wok = r3_warm_wait(d3s_wm);
        d3_say(bufaddr(d3s_m_wm), 40);
        put_num(wsub(r3s_now(), t0) / 1000000);
        put(10);
        flush();
    }
    return 0;
}

// Between blocks (state_disk3.tl d3_idle): a background warm-up's end
// reported once (its time from the open's post).
fn d3s_warm_poll() -> u64 {
    if d3s_wpend != 1 || d3s_up != 1 {
        return 0;
    }
    if r3_warm_done() == 0 {
        return 0;
    }
    d3s_wpend = 0;
    d3s_wok = 1;
    d3_say(bufaddr(d3s_m_wbd), 46);
    put_num(wsub(r3s_now(), d3s_wt0) / 1000000);
    put(10);
    return flush();
}

// r3 started at store open (r3_start: its mapping and the JIT keccak).
fn d3s_go() -> u64 {
    let r = d3s_pins();
    if r3_start(r, d3s_inl, d3s_flush) != 0 {
        return d3s_fail(R3Err.Dead);
    }
    d3s_up = 1;
    v3p_catchup(v2l_fcount());
    d3s_warm(1);
    return 0;
}

// r3 restarted between blocks (the block path: r3_respawn allocates nothing).
fn d3s_regp() -> u64 {
    let r = d3s_pins();
    if r3_respawn(r, d3s_inl, d3s_flush) != 0 {
        return d3s_fail(R3Err.Dead);
    }
    d3s_up = 1;
    // over the pages: the finalized layers above them first (the kept ones
    // are slots above the head, which the next sync streams)
    if d3t_nocatch() == 0 {
        v3p_catchup(v2l_fcount());
    }
    d3s_warm(0);
    return 0;
}

fn d3s_stop() -> u64 {
    r3_stop(r3_prod(D3sProd.Stop));
    let w = 0;
    while w < 16 fuel 16 {
        // under the stager the slots are its to release (d3x_r3_fork)
        if v3p_slot[w] != 0 && d3x_on != 1 {
            v2e_release(v3p_slot[w]);
            v3p_slot[w] = 0;
        }
        w = w + 1;
    }
    return 0;
}

// TL_D3_R3_MIB's default, a worker's resident budget (its pool footprint):
// a quarter of the memory the process has (cg MiB: its memory cgroup's
// limit or the machine's RAM, the smaller, lib/layout.tl ly_mib) shared by
// the nw workers, at least 384: 1536 at a 24 GiB cap and 4 workers, the
// live budget the 10 GiB cold-heavy load ran with (3072 was OOM-killed in
// its warm phase). The 75 GiB 150k load holds each worker at a 1,280 MiB
// footprint, under it; a restart every few blocks there (a 768 MiB budget)
// stopped the chain (docs/engine/r3_bound.md).
fn d3s_mib_def(cg: u64, nw: u64) -> u64 {
    let dv = wmul(nw, 4);
    if cg == 0 || dv == 0 {
        return 1536;
    }
    let m = cg / dv;
    if m < 384 {
        return 384;
    }
    return m;
}

// At store open (sb_store_load): r3 on unless TL_D3_R3=0 (finalization takes
// r3's root and keeps layers since aff31a7e: docs/engine/disk3.md 4).
fn d3s_start() -> u64 {
    if d3s_up == 1 || d3_store == 0 {
        return 0;
    }
    let n = d3_env_read();
    d3s_on = d3s_env(bufaddr(d3s_k_on), 9, n, 1);
    if d3s_on != 1 {
        return 0;
    }
    d3s_nw = d3s_env(bufaddr(d3s_k_w), 11, n, ly_count(LY_R3D3));
    if d3s_nw > R3_WMAX {
        d3s_nw = R3_WMAX;
    }
    ly_use(LY_R3D3, d3s_nw);
    d3s_flush = d3s_env(bufaddr(d3s_k_fl), 15, n, 4096);
    d3s_epoch = d3s_env(bufaddr(d3s_k_ep), 15, n, 256);
    d3s_mib = d3s_env(bufaddr(d3s_k_mib), 13, n, d3s_mib_def(ly_mib(), d3s_nw));
    d3s_xu = d3s_env(bufaddr(d3s_k_xu), 12, n, 0);
    d3s_evk = d3s_env(bufaddr(d3s_k_evk), 15, n, 0);
    d3s_evall = d3s_env(bufaddr(d3s_k_eva), 15, n, 0);
    // the test builds' canary (tests/d3_canary.tl d3t_r3_evcan)
    d3s_evcan = d3t_r3_evcan();
    // the test builds' canary knobs (tests/d3_canary.tl; a no-op in a node:
    // node/state_disk3_canary_none.tl)
    d3t_env(n);
    // an "r3:" line of root timings every that many roots (0: none)
    r3_stat_every = d3s_env(bufaddr(d3s_k_st), 15, n, 0);
    // the warm-up's wait at open, ms (0: no warm-up)
    d3s_wm = d3s_env(bufaddr(d3s_k_wm), 14, n, 30000);
    // 1: the open does not wait for it (default 0 until a box A/B)
    d3s_wbg = d3s_env(bufaddr(d3s_k_wbg), 14, n, 0);
    // given roots: every layer merged (pages and summaries agree), v2 roots
    // nothing from here on
    d3_rc(v2_given_settle(), 8);
    // the bucket records' arena (once: a run path maps nothing)
    d3s_bk_init();
    d3s_go();
    d3_say(bufaddr(d3s_m_on), 40);
    put_num(d3s_nw);
    d3_say(bufaddr(d3s_m_mib), 24);
    put_num(d3s_mib);
    put(10);
    return 0;
}

// --- streaming -------------------------------------------------------------------

// Account entry e at its visible state: r3_acct of its fields, or
// r3_delacct when it does not exist.
fn d3s_acct_e(e: u64) -> u64 {
    let p = r3_prod(D3sProd.Acct);
    let b = bufaddr(d3s_b);
    v3t_aget(e, b);
    let hk = v3t_ahk(e);
    if v3t_r(b, 112, 0) == 0 {
        return r3_delacct(p, hk);
    }
    return r3_acct(p, hk, v3t_r(b, 112, 8), mpt_sl(b, 112, 16, 32), mpt_sl(b, 112, 48, 32), mpt_sl(b, 112, 80, 32));
}

// Slot entry s at its visible value, when its account exists (an absent
// account's storage went with its r3_delacct).
fn d3s_slot_e(s: u64) -> u64 {
    let a = v3t_sacct(s);
    if v3t_aexists(a) == 0 {
        return 0;
    }
    let p = r3_prod(D3sProd.Slot);
    let v = bufaddr(d3s_v);
    v3t_sget(s, v);
    return r3_slot(p, v3t_ahk(a), v3t_shs(s), v);
}

// Account entry e rebuilt at its visible state (a wipe r3 applied was
// undone): gone, then made again with its storage.
fn d3s_rebuild(e: u64) -> u64 {
    d3s_n_rebuild = wadd(d3s_n_rebuild, 1);
    let p = r3_prod(D3sProd.Rebuild);
    let hk = v3t_ahk(e);
    r3_delacct(p, hk);
    if v3t_aexists(e) == 0 {
        return 0;
    }
    d3s_acct_e(e);
    if v3t_awipe(e) == 0 {
        // the store's slots by hashed key: the finalized ones and the kept
        // layers on the path (another fork's popped first), whose slots the
        // path's writes below stream again
        d3_kpop_to(d3_kprefix());
        // the stager's store at the committed head (node/state_disk3_stx.tl)
        d3x_sync();
        v2_slots_iter(v3t_aaddr(e));
        let k = bufaddr(d3s_k);
        let v = bufaddr(d3s_v);
        let hs = bufaddr(d3s_hs);
        let it = 0;
        while it < 4294967296 && v2_next(k, v) == 1 fuel 4294967296 {
            v2_next_hs(hs);
            r3_slot(p, hk, hs, v);
            it = it + 1;
        }
    }
    // and every slot of it the current path wrote, at its visible value
    let ep = v3t_stamp_new();
    let c = d3_top();
    let n = 0;
    while c < D3_OV && n < D3_OV fuel D3_OV {
        let u = v3t_ov_slist(c);
        let k2 = 0;
        while u != 0 && k2 < V3T_SVMAX fuel V3T_SVMAX {
            let s = v3t_sv_ent(u);
            if v3t_sacct(s) == e && v3t_stamp(v3t_own(D3Site.Stamp), 2, s, ep) == 1 {
                d3s_slot_e(s);
            }
            u = v3t_sv_next(u);
            k2 = k2 + 1;
        }
        c = v3t_par(c);
        n = n + 1;
    }
    return 0;
}

// 1 when account entry e has a wipe in slots d3s_p[k ..] (old 1) or
// d3s_c[k ..] (old 0).
fn d3s_wiped(e: u64, k: u64, old: u64) -> u64 {
    let n = d3s_nc;
    if old == 1 {
        n = d3s_np;
    }
    let i = k;
    while i < n && i < D3_OV fuel D3_OV {
        let x = d3s_c[i];
        if old == 1 {
            x = d3s_p[i];
        }
        if v3t_awipe_in(e, x) != 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Account entry e at the current position after a move whose paths share
// their first k slots.
fn d3s_acct_sync(e: u64, k: u64) -> u64 {
    if d3s_wiped(e, k, 1) == 1 {
        return d3s_rebuild(e);
    }
    if d3s_wiped(e, k, 0) == 1 && v3t_aexists(e) == 1 {
        // destroyed and made again on the new slots: its storage starts
        // empty there
        r3_delacct(r3_prod(D3sProd.Sync), v3t_ahk(e));
    }
    return d3s_acct_e(e);
}

// The accounts (then the slots) the slots d3s_p[k ..] and d3s_c[k ..]
// wrote, streamed at the current position, every key once.
fn d3s_stream(k: u64) -> u64 {
    let ep = v3t_stamp_new();
    let side = 0;
    while side < 2 fuel 2 {
        let n = d3s_np;
        if side == 1 {
            n = d3s_nc;
        }
        let i = k;
        while i < n && i < D3_OV fuel D3_OV {
            let x = d3s_p[i];
            if side == 1 {
                x = d3s_c[i];
            }
            let v = v3t_ov_alist(x);
            let j = 0;
            while v != 0 && j < V3T_AVMAX fuel V3T_AVMAX {
                let e = v3t_av_ent(v);
                if v3t_stamp(v3t_own(D3Site.Stamp), 1, e, ep) == 1 {
                    d3s_acct_sync(e, k);
                    d3s_n_skeys = wadd(d3s_n_skeys, 1);
                }
                v = v3t_av_next(v);
                j = j + 1;
            }
            i = i + 1;
        }
        side = side + 1;
    }
    let ep2 = v3t_stamp_new();
    side = 0;
    while side < 2 fuel 2 {
        let n2 = d3s_np;
        if side == 1 {
            n2 = d3s_nc;
        }
        let i2 = k;
        while i2 < n2 && i2 < D3_OV fuel D3_OV {
            let x2 = d3s_p[i2];
            if side == 1 {
                x2 = d3s_c[i2];
            }
            let u = v3t_ov_slist(x2);
            let j2 = 0;
            while u != 0 && j2 < V3T_SVMAX fuel V3T_SVMAX {
                let s = v3t_sv_ent(u);
                if v3t_stamp(v3t_own(D3Site.Stamp), 2, s, ep2) == 1 {
                    d3s_slot_e(s);
                    d3s_n_skeys = wadd(d3s_n_skeys, 1);
                }
                u = v3t_sv_next(u);
                j2 = j2 + 1;
            }
            i2 = i2 + 1;
        }
        side = side + 1;
    }
    return 0;
}

// r3's position moved to the current one (d3_top), streaming what differs.
fn d3s_sync() -> u64 {
    if d3s_up == 0 {
        return 0;
    }
    let top = d3_top();
    if top == d3s_top {
        return 0;
    }
    // r3's rings have one producer: a forked copy of the node halts (93)
    d3_owner();
    d3s_n_sync = wadd(d3s_n_sync, 1);
    // the current path, oldest first: its length, then filled from the top
    let n = 0;
    let c = top;
    while c < D3_OV && n < D3_OV fuel D3_OV {
        n = n + 1;
        c = v3t_par(c);
    }
    let i = n;
    c = top;
    while c < D3_OV && i > 0 && i <= D3_OV fuel D3_OV {
        i = i - 1;
        d3s_c[i] = c;
        c = v3t_par(c);
    }
    d3s_nc = n;
    let k = 0;
    while k < d3s_np && k < n && k < D3_OV && d3s_p[k] == d3s_c[k] fuel D3_OV {
        k = k + 1;
    }
    d3s_stream(k);
    i = 0;
    while i < n && i < D3_OV fuel D3_OV {
        d3s_p[i] = d3s_c[i];
        i = i + 1;
    }
    d3s_np = n;
    d3s_top = top;
    return 0;
}

// 1 when a write in the open block streams on its own (r3 is at the current
// position); else r3 was synced, which streamed the write with the rest.
fn d3s_live() -> u64 {
    if d3s_up == 0 {
        return 0;
    }
    if d3s_top != d3_top() {
        d3s_sync();
        return 0;
    }
    d3s_n_live = wadd(d3s_n_live, 1);
    return 1;
}

// --- the record table's writes and moves, wrapped -----------------------------------

// The record table and r3's rings have one writer: the process that opened
// the store and started r3 (node/state_disk3.tl d3_owner, store/r3.tl
// r3_prod). With r3 up every wrapper below checks r3's handle first, one
// load (0 in every forked child: a MADV_WIPEONFORK page), so a forked
// process halts (93) before it changes the shared table, not only at
// begin_block, ovl_open and the commits: TL_PAR's per-block workers, forked
// with the block open, executed their share of it through bk_state_* and
// wrote the parent's open slot, then r3's rings.
fn d3s_own() -> u64 {
    if d3s_up == 1 && r3_isprod() == 0 {
        return d3_die(93);
    }
    d3_wv = wadd(d3_wv, 1);
    return 0;
}

@span(bal, 32, ch, 32, cc, 32) fn d3s_aput(e: u64, exists: u64, nonce: u64, bal: u64, ch: u64, cc: u64) -> u64 {
    d3s_own();
    let rc = v3t_aput(v3t_own(D3Site.Aput), e, exists, nonce, bal, ch, cc);
    if d3s_live() == 1 {
        d3s_acct_e(e);
    }
    return rc;
}

@span(val, 32) fn d3s_sput(s: u64, val: u64) -> u64 {
    d3s_own();
    let rc = v3t_sput(v3t_own(D3Site.Sput), s, val);
    if d3s_live() == 1 {
        d3s_slot_e(s);
    }
    return rc;
}

@span(ch, 32) fn d3s_akill(e: u64, ch: u64) -> u64 {
    d3s_own();
    let rc = v3t_akill(v3t_own(D3Site.Akill), e, ch);
    if d3s_live() == 1 {
        d3s_acct_e(e);
    }
    return rc;
}

fn d3s_push(w: u64) -> u64 {
    if d3s_ncap >= D3S_CAP {
        return d3_die(95);
    }
    d3s_cap[d3s_ncap] = w;
    d3s_ncap = d3s_ncap + 1;
    return 0;
}

// Account entry e captured (to rebuild when slot x wiped it).
fn d3s_push_a(e: u64, x: u64) -> u64 {
    let w = e & D3S_E;
    if v3t_awipe_in(e, x) != 0 {
        w = w | D3S_RB;
    }
    return d3s_push(w);
}

// The captured entries streamed at the current position: accounts first.
fn d3s_flush_cap() -> u64 {
    let n = d3s_ncap;
    let ep = v3t_stamp_new();
    let i = 0;
    while i < n && i < D3S_CAP fuel D3S_CAP {
        let w = d3s_cap[i];
        if (w & D3S_SLOT) == 0 && v3t_stamp(v3t_own(D3Site.Stamp), 1, w & D3S_E, ep) == 1 {
            if (w & D3S_RB) != 0 {
                d3s_rebuild(w & D3S_E);
            } else {
                d3s_acct_e(w & D3S_E);
            }
        }
        i = i + 1;
    }
    let ep2 = v3t_stamp_new();
    i = 0;
    while i < n && i < D3S_CAP fuel D3S_CAP {
        let w2 = d3s_cap[i];
        if (w2 & D3S_SLOT) != 0 && v3t_stamp(v3t_own(D3Site.Stamp), 2, w2 & D3S_E, ep2) == 1 {
            d3s_slot_e(w2 & D3S_E);
        }
        i = i + 1;
    }
    d3s_ncap = 0;
    return 0;
}

// state_revert's v3t_revert: the journal's records from cp name the keys
// the undone writes touched; each is streamed at its restored value.
fn d3s_revert(cp: u64) -> u64 {
    d3s_own();
    let ow = v3t_own(D3Site.Revert);
    if d3s_up == 0 || cp > v3t_jn {
        return v3t_revert(ow, cp);
    }
    d3s_sync();
    let o = v3t_open_slot();
    d3s_ncap = 0;
    let i = cp;
    let n = v3t_jn;
    while i < n && i < V3T_JMAX fuel V3T_JMAX {
        let jr = v3t_j(i);
        let kind = v3t_r(jr, V3T_JE, 0);
        let v = v3t_r(jr, V3T_JE, 8);
        if kind == 1 || kind == 3 {
            d3s_push_a(v3t_av_ent(v), o);
        } else if kind == 2 || kind == 4 {
            d3s_push((v3t_sv_ent(v) & D3S_E) | D3S_SLOT);
        }
        i = i + 1;
    }
    let rc = v3t_revert(ow, cp);
    d3s_flush_cap();
    return rc;
}

// The open slot's list of writes captured (before it is freed).
fn d3s_cap_slot(x: u64) -> u64 {
    let v = v3t_ov_alist(x);
    let j = 0;
    while v != 0 && j < V3T_AVMAX fuel V3T_AVMAX {
        d3s_push_a(v3t_av_ent(v), x);
        v = v3t_av_next(v);
        j = j + 1;
    }
    let u = v3t_ov_slist(x);
    let j2 = 0;
    while u != 0 && j2 < V3T_SVMAX fuel V3T_SVMAX {
        d3s_push((v3t_sv_ent(u) & D3S_E) | D3S_SLOT);
        u = v3t_sv_next(u);
        j2 = j2 + 1;
    }
    return 0;
}

// bk_state_abort's v3t_abort: the open block's keys back to the tip's
// values.
fn d3s_abort() -> u64 {
    d3s_own();
    let ow = v3t_own(D3Site.Abort);
    let o = v3t_open_slot();
    if d3s_up == 0 || o >= D3_OV {
        return v3t_abort(ow);
    }
    d3s_sync();
    d3s_ncap = 0;
    d3s_cap_slot(o);
    let rc = v3t_abort(ow);
    if d3s_np > 0 && d3s_p[d3s_np - 1] == o {
        d3s_np = d3s_np - 1;
    }
    d3s_top = V3T_NONE;
    if d3s_np > 0 {
        d3s_top = d3s_p[d3s_np - 1];
    }
    d3s_flush_cap();
    return rc;
}

// ovl_drop's v3t_drop: a position under x moves to x's parent first (as
// v3t_drop would), so r3 follows while x's slots still list their writes.
fn d3s_drop(x: u64) -> u64 {
    d3s_own();
    let ow = v3t_own(D3Site.Drop);
    if d3s_up == 1 && x < D3_OV && v3t_state(x) == 2 && v3t_open_slot() == V3T_NONE {
        let t = v3t_tip_slot();
        if t < D3_OV && v3t_under(t, x) == 1 {
            v3t_position(v3t_par(x));
        }
        d3s_sync();
    }
    return v3t_drop(ow, x);
}

// d3_commit1's v3t_commit1 (the table positioned at x): r3's bottom slot
// becomes the head (nothing changes for r3); another fork's position is
// synced to x first.
fn d3s_commit1(x: u64) -> u64 {
    let t0 = r3s_now();
    let rc = d3s_commit10(x);
    d3_lt(3, t0);
    return rc;
}

fn d3s_commit10(x: u64) -> u64 {
    d3s_own();
    let ow = v3t_own(D3Site.Commit);
    if d3s_up == 0 {
        return v3t_commit1(ow, x);
    }
    if d3s_np == 0 || d3s_p[0] != x {
        d3s_sync();
    }
    let rc = v3t_commit1(ow, x);
    if rc == 0 && d3s_np > 0 && d3s_p[0] == x {
        let n = d3s_np;
        let i = 1;
        while i < n && i < D3_OV fuel D3_OV {
            d3s_p[i - 1] = d3s_p[i];
            i = i + 1;
        }
        d3s_np = n - 1;
        if d3s_np == 0 {
            d3s_top = V3T_NONE;
        }
    }
    d3s_fins = wadd(d3s_fins, 1);
    return rc;
}

// --- roots ----------------------------------------------------------------------------

// 1 when a worker's resident tries passed TL_D3_R3_MIB: its pool footprint
// in units of 128 bytes (r3_wstat 23, store/r3.tl r3_foot: what its pages
// hold, free lists and the prefaulted step included), as of its last close.
// At 75 GiB, 150k offered, a worker's footprint (1,280 MiB) matched its
// private dirty memory (1,324 MiB); the rest of its RSS (884 MiB) was pages
// shared with the stager and its siblings, counted once. TL_D3_R3_XU
// (tests) counts live units (r3_wstat 7) instead.
fn d3s_over() -> u64 {
    if d3s_mib == 0 && d3s_xu == 0 {
        return 0;
    }
    let lim = wmul(d3s_mib, 8192);
    let k = 23;
    if d3s_xu != 0 {
        lim = d3s_xu;
        k = 7;
    }
    let w = 0;
    while w < d3s_nw && w < 16 fuel 16 {
        if r3_wstat(w, k) > lim {
            return 1;
        }
        w = w + 1;
    }
    return 0;
}

// 1 when no published entry the stager has not taken is an xe block: xe's
// seam restarts r3 itself between blocks (node/state_disk3_xe.tl d3e_xrs),
// where it knows which of its pending blocks r3 holds above the head.
fn d3s_xe_free() -> u64 {
    let q0 = d3x_cr(D3X_TAKEN);
    let h = bufaddr(d3s_xh);
    let n = 0;
    while n < 1024 && wadd(q0, n) < d3x_put fuel 1024 {
        d3x_get_at(d3x_er(wadd(q0, n), 0), h, 128, 0, 128);
        if (pf_r64(h, 128, 48) & D3X_FXE) != 0 {
            return 0;
        }
        n = n + 1;
    }
    return 1;
}

// The published entries [a, b) streamed into r3 as its records: account
// deletes and puts, slots by hashed key (codes are not r3's); an xe
// block's from xe's ring (node/state_disk3_xe.tl d3e_xcatch).
fn d3s_xcatch(a: u64, b: u64) -> u64 {
    let p = r3_prod(D3sProd.Xcatch);
    let h = bufaddr(d3s_xh);
    let o = bufaddr(d3s_xo);
    let m = 0;
    let bad = 0;
    let k = 0;
    while k < 1024 && wadd(a, k) < b fuel 1024 {
        let q = wadd(a, k);
        let pos = d3x_er(q, 0);
        d3x_get_at(pos, h, 128, 0, 128);
        let nops = pf_r64(h, 128, 16);
        let at = wadd(pos, 128);
        let i = 0;
        while i < nops && i < 4294967296 fuel 4294967296 {
            d3x_get_at(at, o, 192, 0, 16);
            let kind = pf_r64(o, 192, 0);
            let n = pf_r64(o, 192, 8);
            if n < 16 || n > 192 {
                bad = 1;
                break;
            }
            d3x_get_at(wadd(at, 16), o, 192, 16, n - 16);
            // the test builds' canary: no record (tests/d3_canary.tl)
            kind = d3t_s_kind(kind);
            if kind == D3xOp.Del {
                r3_delacct(p, mpt_sl(o, 192, 40, 32));
                m = wadd(m, 1);
            } else if kind == D3xOp.Put {
                r3_acct(p, mpt_sl(o, 192, 40, 32), pf_r64(o, 192, 72), mpt_sl(o, 192, 80, 32), mpt_sl(o, 192, 112, 32), mpt_sl(o, 192, 144, 32));
                m = wadd(m, 1);
            } else if kind == D3xOp.Slot {
                r3_slot(p, mpt_sl(o, 192, 40, 32), mpt_sl(o, 192, 104, 32), mpt_sl(o, 192, 136, 32));
                m = wadd(m, 1);
            }
            at = wadd(at, n);
            i = i + 1;
        }
        if bad == 0 && (pf_r64(h, 128, 48) & D3X_FXE) != 0 && d3t_s_noxe() == 0 {
            let c = d3e_xcatch(p, pf_r64(h, 128, 96), pf_r64(h, 128, 104));
            if c == 18446744073709551615 {
                bad = 1;
            } else {
                m = wadd(m, c);
            }
        }
        if bad == 1 {
            break;
        }
        k = k + 1;
    }
    if bad == 1 {
        return d3s_fail(D3S_E_XOP);
    }
    d3s_n_xcatch = wadd(d3s_n_xcatch, m);
    return m;
}

// The catch-up's canaries live in the test builds only
// (tests/d3_canary.tl d3t_s_*, d3t_x_ro).
// a restart under the stager that failed (the error line's number; exit 74):
// a catch-up entry's op of a size no op has (or an xe block's range wider
// than xe's ring), r3_rings_reset refused, no ack from the stager, xe's
// pending blocks below r3's position not on a path to the head
const D3S_E_XOP = 120;
const D3S_E_XRESET = 121;
const D3S_E_XACK = 122;
const D3S_E_XPATH = 123;
const D3S_E_XVIEW = 124;           // TL_D3X_SETTLE=stream: the validator's view is not the store the workers forked over

// r3 restarted under the stager between blocks: the workers stopped, the
// rings reset, the stager forks the new ones over its store (every layer
// merged into its pages, so they read the pages alone at entry P; with
// TL_D3X_SETTLE=stream over the pages as they are, and the finalized
// layers above them stream in first), and the published entries from P
// stream in, then xe's pending blocks below r3's position
// (node/state_disk3_xe.tl d3e_xpath); the kept slots and the path stream
// at the next sync, as after any restart.
fn d3s_xrestart() -> u64 {
    r3_stop(r3_prod(D3sProd.Stop));
    // the first step that failed (one exit for them all)
    let e = 0;
    if r3_rings_reset(d3s_nw, d3s_flush) != 0 {
        e = D3S_E_XRESET;
    }
    let pq = D3X_NONE;
    if e == 0 {
        // the slots the validator reserved at open: the stager releases them
        let w = 0;
        while w < 16 fuel 16 {
            if v3p_slot[w] != 0 {
                r3_shw(1024 * w + R3_C_SLOT, v3p_slot[w]);
                v3p_slot[w] = 0;
            }
            w = w + 1;
        }
        pq = d3x_r3_request(d3s_nw, d3s_flush);
        if pq == D3X_NONE {
            e = D3S_E_XACK;
        }
    }
    if e == 0 {
        // the test builds' canary: one entry late (tests/d3_canary.tl)
        pq = d3t_s_pq(pq);
        d3s_up = 1;
        // r3 holds nothing above the entries: the next sync streams the
        // whole kept path (as d3s_pins resets it for a restart over the
        // pages)
        d3s_np = 0;
        d3s_top = V3T_NONE;
        d3s_fins = 0;
        if d3x_stream == 1 {
            // the workers read the pages as the stager had them: its
            // finalized layers above them first (node/state_disk3_stx.tl
            // d3x_r3_layers)
            let lm = d3x_r3_layers();
            if lm == D3X_NONE {
                e = D3S_E_XVIEW;
            } else {
                d3s_n_xcatch = wadd(d3s_n_xcatch, lm);
            }
        }
    }
    if e == 0 {
        d3s_xcatch(pq, d3x_put);
        let xp = d3e_xpath(r3_prod(D3sProd.Xcatch));
        if xp == 18446744073709551615 {
            e = D3S_E_XPATH;
        } else {
            d3s_n_xcatch = wadd(d3s_n_xcatch, xp);
        }
    }
    if e != 0 {
        return d3s_fail(e);
    }
    d3s_warm(0);
    d3s_n_xrest = wadd(d3s_n_xrest, 1);
    d3s_n_restart = wadd(d3s_n_restart, 1);
    // one line a restart (its number, the close it follows, the entries
    // caught up, the idles past the budget whose restart waited so far: xe's
    // seam, d3e_xrs), for the merges' history in a node log
    d3_say(bufaddr(d3s_m_xr), 32);
    put_num(d3s_n_xrest);
    put(32);
    put_num(d3s_bn);
    put(32);
    put_num(wsub(d3x_put, pq));
    put(32);
    put_num(d3s_n_xdefer);
    put(10);
    flush();
    return 0;
}

var d3s_m_xr: [u8; 32] = "state_disk3: r3 restart ";

// d3_close with r3 on: the state at the current position, closed and rooted.
@span(out32, 32) fn d3s_root(out32: u64) -> u64 {
    let bn = d3s_post();
    d3s_take(bn, out32);
    d3s_ns = wadd(d3s_ns, wsub(r3s_now(), d3s_pt0));
    return 0;
}

// The root of close bn made early (node/state_disk3.tl state_root_pre).
@span(out32, 32) fn d3s_take_pre(bn: R3Close, out32: u64) -> u64 {
    d3s_take(bn, out32);
    d3s_ns = wadd(d3s_ns, wsub(r3s_now(), d3s_pt0));
    return 0;
}

// The state at the current position closed in r3, its root not waited for
// (the pipelined node's deferral, node/state_disk3_pipe.tl): the close's
// number, for d3s_take. A root the pipeline deferred is collected first
// when r3 restarts (a restart forgets its roots) or the close is 32 past
// it (r3 keeps the last 64).
fn d3s_post() -> R3Close {
    d3_owner();
    let dch = 0;
    if d3x_on == 1 {
        // the stager's store: r3 is not restarted (its workers would read
        // this process's summaries), its records stop after a depth change
        d3x_depth_moved();
    } else if d3s_inl == 0 && v2g_stat(11) != d3s_loads {
        // an adoption loaded a trie at a new depth: r3 learns depths at a start
        dch = 1;
        d3s_n_drest = wadd(d3s_n_drest, 1);
    }
    let rs = 0;
    if d3x_on != 1 && d3s_inl == 0 && (dch == 1 || (d3s_epoch > 0 && d3s_fins >= d3s_epoch && (v2l_fcount() <= 8 || d3s_fins >= wmul(d3s_epoch, 2)))) {
        rs = 1;
    }
    if d3x_on == 1 && d3s_inl == 0 && d3s_over() == 1 && d3s_xe_free() == 1 {
        rs = 2;
    }
    if d3p_blk != 0 && (rs != 0 || wsub(d3s_bn, d3p_bn) >= 32) {
        d3p_settle(0);
    }
    if rs == 2 {
        d3s_xrestart();
    }
    if rs == 1 {
        // rebase on the store: the workers' pinned views go back
        d3s_stop();
        d3s_regp();
        d3s_n_restart = wadd(d3s_n_restart, 1);
    }
    d3s_sync();
    d3s_pt0 = r3s_now();
    d3s_ctop = d3_top();
    d3s_cbn = d3s_bn;
    r3_close(r3_prod(D3sProd.Close), d3s_bn);
    let bn = d3s_bn;
    d3s_bn = wadd(d3s_bn, 1);
    d3s_evict();
    return bn;
}

// After a close, under the stager with TL_D3_R3_EVICT=K: when the stager
// published a generation newer than the last eviction's (node/
// state_disk3_stx.tl d3x_gen_note: with the r3 close of the block its pages
// hold) and some worker's pool footprint passed three quarters of its
// budget (TL_D3_R3_EVALL=1: always), every worker moves its view to that
// generation and frees the storage tries untouched since that close and
// for K closes (store/r3.tl r3_evict). A worker that cannot move refuses
// (r3_wstat 25). The restart past the budget (d3s_over) stays the fallback.
fn d3s_evict() -> u64 {
    if d3s_evk == 0 || d3x_on != 1 || d3s_inl == 1 || d3s_up != 1 {
        return 0;
    }
    d3x_gen_read();
    if d3x_ggen == 0 || d3x_gcl == 0 || d3x_ggen == d3s_evgen {
        return 0;
    }
    if d3s_evall != 1 && d3s_near() == 0 {
        return 0;
    }
    let e = wsub(d3x_gcl, 1);
    if d3s_evcan == 1 {
        e = wsub(d3s_bn, 1);
    }
    if e >= d3s_bn {
        return 0;
    }
    r3_evict(r3_prod(D3sProd.Evict), e, d3s_bn, d3s_evk, wsub(d3x_ggen, 1));
    d3s_evgen = d3x_ggen;
    d3s_n_evict = wadd(d3s_n_evict, 1);
    // one line an eviction (at most one a generation): its number, the
    // close it names, the generation, the tries freed and refused so far
    d3_say(bufaddr(d3s_m_ev3), 24);
    put_num(d3s_n_evict);
    put(32);
    put_num(e);
    put(32);
    put_num(wsub(d3x_ggen, 1));
    put(32);
    put_num(d3s_evstat(1));
    put(32);
    put_num(d3s_evstat(2));
    put(10);
    flush();
    return 0;
}

// 1 when some worker's pool footprint passed three quarters of
// TL_D3_R3_MIB.
fn d3s_near() -> u64 {
    if d3s_mib == 0 {
        return 0;
    }
    let lim = wmul(d3s_mib, 6144);
    let w = 0;
    while w < d3s_nw && w < 16 fuel 16 {
        if r3_wstat(w, 23) > lim {
            return 1;
        }
        w = w + 1;
    }
    return 0;
}

// Evictions asked, tries the workers freed, and evictions a worker refused.
fn d3s_evstat(i: u64) -> u64 {
    if i == 0 {
        return d3s_n_evict;
    }
    let s = 0;
    let w = 0;
    while w < d3s_nw && w < 16 fuel 16 {
        s = wadd(s, r3_wstat(w, 23 + i));
        w = w + 1;
    }
    return s;
}

// Root bn (a close d3s_post made) into out32, waiting while r3's workers
// root it; r3 failed: exit 74.
@span(out32, 32) fn d3s_take(bn: R3Close, out32: u64) -> u64 {
    let e = r3_root(bn, out32);
    if e != 0 {
        return d3s_fail(e);
    }
    d3s_n_roots = wadd(d3s_n_roots, 1);
    return 0;
}

var d3s_pt0: u64;                  // d3s_post's close time (ns)

// r3's storage roots of close bn (every account its writes changed since
// the close before) into d3s_srs as v2 takes them (store/v2_wal.tl
// v2_finalize_given's srs: hashed owner | storage root | exists): their
// bytes, or D3_NONE when the export is gone or overflowed.
fn d3s_give(bn: R3Close) -> u64 {
    let n = r3_sroot_n(bn);
    if n == R3_SR_NONE || n > V2G_SRCAP {
        return D3_NONE;
    }
    let k = 0;
    while k < n && k < V2G_SRCAP fuel V2G_SRCAP {
        let o = wmul(k, V2G_SRE);
        if o > 75497472 - V2G_SRE {
            return D3_NONE;
        }
        let ex = r3_sroot_get(bn, k, mpt_sl(bufaddr(d3s_srs), 75497472, o, 32), mpt_sl(bufaddr(d3s_srs), 75497472, wadd(o, 32), 32));
        v3t_w(bufaddr(d3s_srs), 75497472, wadd(o, 64), ex);
        k = k + 1;
    }
    return wmul(n, V2G_SRE);
}

// A store call that says r3's state and the batch disagree (19: an account
// exists in one and not the other) stops the node (exit 73).
fn d3s_agree(rc: u64, num: u64) -> u64 {
    if rc == 19 {
        flush();
        d3_say(bufaddr(d3s_m_sr), 80);
        put_num(num);
        put(10);
        flush();
        exit(73);
    }
    return rc;
}

// d3_keep with r3: sealed slot x kept as v2's next unfinalized layer with
// the root it was sealed with (r3's, from r3's last close, at x) and the
// storage roots r3 exported for that close, when the slots below it are the
// kept chain (another fork's kept slots popped first) and it destroys
// nothing (v2 keeps no wipe). Its finalization then writes the kept layer
// (v2_finalize_kept): nothing roots again.
fn d3s_keep(x: u64) -> u64 {
    if x >= D3_OV || v3t_ov_wipes(x) != 0 || d3_oroot_ok[x] != 1 {
        return 0;
    }
    d3_kpop_to(d3_kprefix());
    if d3_nk >= 64 {
        return 0;
    }
    let p = v3t_par(x);
    if p == V3T_NONE {
        if d3_nk != 0 {
            return 0;
        }
    } else if d3_nk == 0 || d3_kept[d3_nk - 1] != p {
        return 0;
    }
    let w = v3t_ov_count(x);
    // a slot that wrote something: r3's last close was at it (the export
    // names every account it changed)
    if w != 0 && (d3s_ctop != x || wadd(d3s_cbn, 1) != d3s_bn) {
        d3s_n_krefused = wadd(d3s_n_krefused, 1);
        return 0;
    }
    let srn = 0;
    if w != 0 {
        srn = d3s_give(d3s_cbn);
        if srn > 75497472 {
            d3s_n_krefused = wadd(d3s_n_krefused, 1);
            return 0;
        }
    }
    if d3x_on == 1 {
        // the stager's entry built now, published at the commit
        // (node/state_disk3_stx.tl): no v2 layer here
        let rec = 0;
        if w != 0 {
            rec = 1;
        }
        let k0 = d3_nk;
        if k0 >= 64 {
            return 0;
        }
        d3x_kq[x] = d3x_build(x, d3s_cbn, srn, rec, d3_orootp(x));
        d3_kept[k0] = x;
        d3_nk = k0 + 1;
        d3_n_keeps = wadd(d3_n_keeps, 1);
        d3s_n_keep = wadd(d3s_n_keep, 1);
        return 0;
    }
    v2_abort();
    if w != 0 {
        d3_stage_path(x, p);
    }
    d3s_bk_keep(x, d3s_cbn, w);
    // the admission side table's write horizon (store/v3_pf.tl)
    v3p_note_staged();
    let sn = srn;
    if sn > 75497472 {
        return 0;
    }
    let rc = d3s_agree(v2_keep_given(d3_onum[x], d3_orootp(x), mpt_sl(bufaddr(d3s_srs), 75497472, 0, sn), sn), d3_onum[x]);
    if rc != 0 {
        v2_abort();
        d3s_n_krefused = wadd(d3s_n_krefused, 1);
        return 0;
    }
    let k = d3_nk;
    if k >= 64 {
        return 0;
    }
    d3_kept[k] = x;
    d3_nk = k + 1;
    d3_n_keeps = wadd(d3_n_keeps, 1);
    d3s_n_keep = wadd(d3s_n_keep, 1);
    return 0;
}

// d3_commit1 with r3 for slot x not kept (a child of the head, the table
// positioned at x, no kept layer left): r3 closed at the head, then at x, so
// the second close's export names every account x changed over the head;
// its root must be the one x was sealed with (exit 73); x's writes staged,
// given those storage roots and finalized with that root.
fn d3s_fin(x: u64) -> u64 {
    let r = bufaddr(d3s_rt);
    let srn = D3_NONE;
    let tries = 0;
    while tries < 3 && srn == D3_NONE fuel 3 {
        tries = tries + 1;
        v3t_position(V3T_NONE);
        d3s_root(r);
        v3t_position(x);
        d3s_root(bufaddr(d3s_fr));
        // a restart in between streams more than x: its export may
        // overflow, then the pair runs again
        srn = d3s_give(d3s_cbn);
    }
    if srn > 75497472 {
        return d3s_fail(R3Err.Export);
    }
    // the second close's bucket records (no kept layer is left: the arena's
    // start is free)
    let bkn = 0;
    if d3_nk == 0 && d3x_on != 1 {
        bkn = d3s_bk_copy(d3s_cbn, 0, D3S_BKA);
    }
    if d3_oroot_ok[x] == 1 && v3t_eq32(bufaddr(d3s_fr), 32, 0, d3_orootp(x), 32, 0) != 1 {
        flush();
        d3_say(bufaddr(d3s_m_fin), 64);
        put_num(d3_onum[x]);
        put(10);
        flush();
        exit(73);
    }
    if d3x_on != 1 {
        d3_stage_path(x, V3T_NONE);
    }
    d3s_n_fin = wadd(d3s_n_fin, 1);
    // the test builds' canary: a root off by a bit (tests/d3_canary.tl)
    d3t_fin(d3s_n_fin, bufaddr(d3s_fr));
    if d3x_on == 1 {
        // the stager stages and finalizes it (node/state_disk3_stx.tl)
        v3t_store_ahead(v3t_own(D3Site.Store));
        let q = d3x_build(x, d3s_cbn, srn, 1, bufaddr(d3s_fr));
        d3x_publish(q, wadd(v3t_epoch, 1), bufaddr(d3s_fr));
        d3x_n_fpub = wadd(d3x_n_fpub, 1);
        return 0;
    }
    v3t_store_ahead(v3t_own(D3Site.Store));
    d3s_bk_hand(d3_onum[x], 0, bkn);
    v3p_note_staged();
    let sn = srn;
    if sn > 75497472 {
        return d3s_fail(R3Err.Export);
    }
    let rc = d3s_agree(v2_finalize_given(d3_onum[x], bufaddr(d3s_fr), mpt_sl(bufaddr(d3s_srs), 75497472, 0, sn), sn), d3_onum[x]);
    d3_rc(rc, 6);
    return 0;
}

var d3s_fr: [u8; 32];

// --- r3's bucket records (store/v2_merge.tl v2g_buckets) ---------------------------
// After a close r3 exports, per bucket of a v2 trie (D >= 1) the close's
// writes touched, that bucket's summary at the close's state (r3_bk_n /
// r3_bk_get, D3S_BKE bytes each, gone once block bn + 2 closes). v2 takes a
// finalized block's records right before its finalization and its merges
// install them instead of rebuilding those buckets from their leaves
// (store/v2_root.tl's v2f_ section). They follow the storage roots'
// freshness rule: a kept slot's are copied at its keep, from the close at
// that slot (d3s_keep), and handed to v2 at its kept finalization
// (d3s_bk_kept); a finalization from staging copies the second close's
// (d3s_fin). A record set that is gone or does not fit is none: v2 then
// rebuilds the block's buckets, so records are only ever an optimization;
// a merge's root check still holds every installed hash, and every
// TL_V2_RECHECK-th merge (16) rebuilds and compares them. Records of
// several close states may cover more buckets than the block changed;
// each describes the slot's own state, which is what v2 keeps. r3 learns a
// trie's depth once per start, so after an adoption that loaded a trie at
// a new depth (v2g_stat 11 moved) r3 restarts at its next root.
const D3S_BKA = 268435456;         // the records' arena (NORESERVE): kept slots' as a ring, a finalization's at 0
const D3S_BKE = 296;               // one record (r3's R3_BKE, v2's V2F_RE)
var d3s_bka: u64;
// Per kept slot: its records' position in the kept ring and their bytes (0:
// none). Positions are absolute (64-bit, from 0 at an empty chain; the
// offset in the arena is the position modulo the ring's size, d3s_bkring),
// so the chain's span from its bottom slot's position to its top's end is a
// difference at full width: a full ring (span = size) and an empty one
// (span 0) never meet at one offset.
var d3s_kbo: [u64; 1040];
var d3s_kbn: [u64; 1040];
var d3s_bkcap: u64;                // the kept ring's bytes: D3S_BKA (the test builds: TL_D3S_BKR records, tests/d3_canary.tl)
var d3s_n_bkwrap: u64;             // keeps placed at the ring's start (the end had no room)
var d3s_n_bkfull: u64;             // keeps that filled the ring exactly
var d3s_loads: u64;                // v2's trie loads (v2g_stat 11) at r3's (re)start
var d3s_n_bk: u64;                 // records handed to v2
var d3s_n_bkx: u64;                // finalizations with none (gone, overflowed or no room)
var d3s_n_drest: u64;              // restarts for a depth change

var d3s_bkready: u64;

@once fn d3s_bk_init() -> u64 {
    if d3s_bkready == 1 {
        return 0;
    }
    d3s_bka = mpt_block(D3S_BKA, 1);
    d3s_bkready = 1;
    return 0;
}

@span(return, n) fn d3s_bkat(off: u64, n: u64) -> u64 {
    if d3s_bka == 0 || off > D3S_BKA || n > D3S_BKA - off {
        exit(95);
    }
    return mpt_sl(d3s_bka, D3S_BKA, off, n);
}

// r3's records of close bn into the arena at off, when they fit in room
// bytes: their bytes, or 0 (gone, overflowed, or no room).
fn d3s_bk_copy(bn: R3Close, off: u64, room: u64) -> u64 {
    if d3s_bka == 0 {
        return 0;
    }
    let n = r3_bk_n(bn);
    if n == R3_SR_NONE || n > V2F_PCAP {
        return 0;
    }
    let bytes = wmul(n, D3S_BKE);
    if bytes > room || off > D3S_BKA || bytes > D3S_BKA - off {
        return 0;
    }
    let k = 0;
    while k < n && k < V2F_PCAP fuel V2F_PCAP {
        r3_bk_get(bn, k, d3s_bkat(wadd(off, wmul(k, D3S_BKE)), D3S_BKE));
        k = k + 1;
    }
    // the test builds' canary: the first record's leaf count off by one
    // (tests/d3_canary.tl)
    d3t_bk(off, n);
    return bytes;
}

// Block's records (n bytes at off in the arena) pending for its next
// finalization; n 0 clears any left pending.
fn d3s_bk_hand(block: BlockNum, off: u64, n: Len) -> u64 {
    if n == 0 || d3s_bka == 0 || off > D3S_BKA || n > D3S_BKA - off {
        d3s_n_bkx = wadd(d3s_n_bkx, 1);
        return v2g_buckets(block, bufaddr(d3s_k), 0);
    }
    if v2g_buckets(block, d3s_bkat(off, n), n) != 0 {
        d3s_n_bkx = wadd(d3s_n_bkx, 1);
        return 0;
    }
    d3s_n_bk = wadd(d3s_n_bk, n / D3S_BKE);
    return 0;
}

// The kept ring's size in bytes: D3S_BKA, or the test size (TL_D3S_BKR).
@total fn d3s_bkring() -> u64 {
    if d3s_bkcap < D3S_BKE || d3s_bkcap > D3S_BKA {
        return D3S_BKA;
    }
    return d3s_bkcap;
}

const D3S_NOPOS = 18446744073709551615;

// Where bytes of records go in a kept ring of cap bytes after the chain
// [b0, e) (absolute positions, e - b0 at most cap): e when they fit
// between the chain's end and the ring's end (or up to the bottom slot's
// records, when the chain wrapped), else the ring's next start when they
// fit there below the bottom slot's records, else D3S_NOPOS. Every byte
// placed is outside [b0, e) modulo cap: the span from b0 to the placed
// end is at most cap.
@total fn d3s_bk_place(e: u64, b0: u64, cap: u64, bytes: u64) -> u64 {
    if cap == 0 || e < b0 || wsub(e, b0) > cap || bytes == 0 || bytes > cap {
        return D3S_NOPOS;
    }
    let free = wsub(cap, wsub(e, b0));
    let off = e % cap;
    let room = wsub(cap, off);
    if room > free {
        room = free;
    }
    if bytes <= room {
        return e;
    }
    if off > 0 && free > wsub(cap, off) && bytes <= wsub(free, wsub(cap, off)) {
        return wadd(e, wsub(cap, off));
    }
    return D3S_NOPOS;
}

// The bytes of r3's records of close bn, or 0 (gone or overflowed).
fn d3s_bk_bytes(bn: R3Close) -> u64 {
    let n = r3_bk_n(bn);
    if n == R3_SR_NONE || n > V2F_PCAP {
        return 0;
    }
    return wmul(n, D3S_BKE);
}

// Kept slot x's records copied from close bn into the arena's ring, after
// the kept chain's (x not yet on it; w 0: none), where d3s_bk_place puts
// them.
fn d3s_bk_keep(x: u64, bn: R3Close, w: u64) -> u64 {
    if x >= D3_OV {
        return 0;
    }
    let cap = d3s_bkring();
    let e = 0;
    let b0 = 0;
    if d3_nk > 0 && d3_nk <= 64 {
        let top = d3_kept[d3_nk - 1];
        let bot = d3_kept[0];
        if top < D3_OV && bot < D3_OV {
            e = wadd(d3s_kbo[top], d3s_kbn[top]);
            b0 = d3s_kbo[bot];
        }
    }
    d3s_kbo[x] = e;
    d3s_kbn[x] = 0;
    if w == 0 || d3s_bka == 0 {
        return 0;
    }
    let bytes = d3s_bk_bytes(bn);
    let pos = d3s_bk_place(e, b0, cap, bytes);
    if pos == D3S_NOPOS {
        return 0;
    }
    let n = d3s_bk_copy(bn, pos % cap, bytes);
    if n == 0 {
        return 0;
    }
    d3s_kbo[x] = pos;
    d3s_kbn[x] = n;
    if pos != e {
        d3s_n_bkwrap = wadd(d3s_n_bkwrap, 1);
    }
    if wsub(wadd(pos, n), b0) == cap {
        d3s_n_bkfull = wadd(d3s_n_bkfull, 1);
    }
    return 0;
}

// node/state_disk3.tl d3_commit1, right before v2_finalize_kept of kept
// slot x: its records pending.
fn d3s_bk_kept(x: u64) -> u64 {
    if d3s_up == 0 || x >= D3_OV {
        return 0;
    }
    return d3s_bk_hand(d3_onum[x], d3s_kbo[x] % d3s_bkring(), d3s_kbn[x]);
}

// "r3 roots= live= syncs= synced= rebuilt= restarts= finchecked= rootns="
// (tests: tests/node/state_disk3/run.sh reads it).
var d3s_words: [u8; 192] = "r3 roots=| live=| syncs=| synced=| rebuilt=| restarts=| finchecked=| rootns=| kept=| keeprefused=| bkrec=| bknone=| depthrestarts=| bkinst=| bkcmp=| bkwrap=| bkfull=|";

fn d3s_report() -> u64 {
    let k = 0;
    let i = 0;
    while k < 17 fuel 17 {
        while i < 192 && d3s_words[i] != '|' fuel 192 {
            put(d3s_words[i]);
            i = i + 1;
        }
        if i < 192 {
            i = i + 1;
        }
        put_num(d3s_stat(k + 1));
        k = k + 1;
    }
    put(10);
    flush();
    if d3s_evk != 0 {
        // "state_disk3: r3 evictions N tries T refused F"
        d3_say(bufaddr(d3s_m_ev0), 32);
        put_num(d3s_evstat(0));
        d3_say(bufaddr(d3s_m_ev1), 8);
        put_num(d3s_evstat(1));
        d3_say(bufaddr(d3s_m_ev2), 16);
        put_num(d3s_evstat(2));
        put(10);
        flush();
    }
    // the stager's (node/state_disk3_stx.tl)
    return d3x_report();
}

// Counters: 0 r3 on, 1 roots, 2 writes streamed live, 3 moves synced, 4
// keys streamed by moves, 5 accounts rebuilt, 6 restarts, 7 finalizations
// from staging (each root checked against the sealed one), 8 ns from close
// to root, 9 slots kept with r3's root, 10 keeps refused, 11 bucket records
// handed to v2, 12 finalizations handed none, 13 restarts for a depth
// change, 14 records v2's merges installed, 15 records they checked, 16
// keeps placed at the kept ring's start, 17 keeps that filled it exactly.
@total fn d3s_stat(i: u64) -> u64 {
    if i == 0 {
        return d3s_up;
    }
    if i == 1 {
        return d3s_n_roots;
    }
    if i == 2 {
        return d3s_n_live;
    }
    if i == 3 {
        return d3s_n_sync;
    }
    if i == 4 {
        return d3s_n_skeys;
    }
    if i == 5 {
        return d3s_n_rebuild;
    }
    if i == 6 {
        return d3s_n_restart;
    }
    if i == 7 {
        return d3s_n_fin;
    }
    if i == 9 {
        return d3s_n_keep;
    }
    if i == 11 {
        return d3s_n_bk;
    }
    if i == 12 {
        return d3s_n_bkx;
    }
    if i == 13 {
        return d3s_n_drest;
    }
    if i == 14 {
        return v2f_stat(0);
    }
    if i == 15 {
        return v2f_stat(1);
    }
    if i == 10 {
        return d3s_n_krefused;
    }
    if i == 16 {
        return d3s_n_bkwrap;
    }
    if i == 17 {
        return d3s_n_bkfull;
    }
    return d3s_ns;
}

unitless d3s_aput.nonce "the account nonce, kept u64: callers pass the literal 0 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
unitless d3s_bkat.off "an arena offset, kept u64: callers pass 0 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
unitless d3s_bk_copy.off "an arena offset, kept u64: callers pass 0 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
unitless d3s_bk_hand.off "an arena offset, kept u64: callers pass 0 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
