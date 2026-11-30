// state_disk3.tl: STATE_FILES=disk3, the node's state backend at layer 2
// (docs/engine/disk3.md): this file defines the bk_state_* calls, the
// state root, checkpoints and the candidate overlays (ovl_*) itself, over
// the resident record table (store/v3_rt.tl) and datadir v2 (store/v2*.tl)
// as the store. It links neither store/state.tl, node/state_full.tl nor
// store/mpt_mem.tl: a read is one probe of the record table (a cold miss
// reads v2 once and fills it), a write is one version in the open block's
// slot, and a root stages the visible values of the blocks the store does
// not hold yet.
//
//   reads     bk_state_account / sload / code / exists / has_storage: the
//             entry of the raw key (filled from v2_account / v2_slot /
//             v2_code on a miss, absent ones too), its newest version on
//             the current path, else its committed value
//   writes    bk_state_set_account / sstore / set_code / destroy /
//             set_config_commitment: store/state.tl's semantics one for
//             one (an sstore of the value it holds is nothing, one to an
//             absent account makes it; set_account keeps the commitment;
//             a destroy wipes the storage)
//   blocks    bk_state_begin_block opens a block on the current position
//             (stacked ones share it, each checking its parent root),
//             state_checkpoint / state_revert journal it, bk_state_abort
//             drops it, bk_state_commit seals it and commits it with the
//             path below it
//   overlays  node/state_full.tl's semantics (node/iface.tl): ovl_open
//             positions the state at a sealed overlay (only path marks
//             change), ovl_seal keeps the open block, ovl_drop drops one
//             and its descendants, ovl_commit finalizes the path to one
//             oldest first (stage its writes, v2_finalize: the WAL record,
//             the fdatasync on the syncer, a delta layer, the merger) and
//             collapses its versions into the committed values
//   root      state_root: cached until a write or a move; else the path's
//             writes the store does not hold (newest visible value per
//             key, wipes as deletes) staged into v2 and rooted
//             (v2_root_pending): d3_close, the W2 seam
//   store     the node input's F line (prestate_load_file -> sb_store_load)
//             opens a datadir v2 (v2w_open replays the WAL): Store Format
//             3, state.v2, the same datadirs disk2 uses
//
// Exits: 89 no store opened (a disk3 node needs the F line), 90 + rc % 10
// a store call failed, 93 a forked process wrote the state (only the
// process that opened the store may), 95 a table is full, 96 a code past
// D3_CODE_CAP, 97 a storage check that needs slot preimages.

@deterministic;

const D3_NONE = 18446744073709551615;
const D3_OV = 1040;                // v3t's overlay slots
const D3_CODE_CAP = 16777216;      // one code
const D3_CCELLS = 1048576;         // code cache cells
const D3_CMAX = 524288;            // codes cached
const D3_CE = 64;                  // code entry: hash 32 | offset | length | flags (1 in the store) | stamp
const D3_CEB = 33554432;           // D3_CMAX * D3_CE
const D3_CIXB = 8388608;           // D3_CCELLS * 8
const D3_CBYTES = 4294967296;      // code bytes (NORESERVE, bump)
const D3_GA = 65536;               // genesis accounts kept for the alloc root
const D3_GS = 1048576;             // genesis slots
const D3_GAE = 96;                 // addr 20 (24) | nonce | balance 32 | code hash 32
const D3_GSE = 96;                 // addr 20 (32) | slot 32 | value 32
const D3_GAB = 6291456;            // D3_GA * D3_GAE
const D3_GSB = 100663296;          // D3_GS * D3_GSE
const D3_ENVB = 131072;
const D3_MAX_MIB = 1048576;
// v3t_own's sites (store/v3_rt.tl: its exit 92 message names one when a
// process other than the table's owner gets there)
enum D3Site {
    Acct = 1,               // d3_acct's miss
    Slot,               // d3_slot's miss
    Code,               // d3_code_get's miss (the shared code cache)
    Setcode,            // bk_state_set_code's d3_cadd
    Pfa,                // the prefetch's account fill (node/state_disk3_pfb.tl)
    Pfs,                // the prefetch's slot fill
    Feed,               // the nonce feeder's adopt (node/state_disk3_hot.tl d3hf_adopt)
    // ... and its writes (every entry of store/v3_rt.tl that writes a shared
    // word takes the token too)
    Aput,               // an account written (node/state_disk3_r3.tl d3s_aput)
    Sput,               // a slot written (d3s_sput)
    Akill,             // an account destroyed (d3s_akill)
    Revert,            // state_revert (d3s_revert)
    Abort,             // the open block dropped (d3s_abort)
    Drop,              // sealed blocks dropped (d3s_drop)
    Commit,            // a block committed (d3s_commit1)
    Evict,             // eviction (d3_evict_idle)
    Srne,              // an account's stored-storage emptiness learned (v3t_aset_srne)
    Store,             // the store's epoch published ahead (v3t_store_ahead)
    Stamp,             // staging's dedup stamp (v3t_stamp)
    Evlim,             // eviction's stamp limit (v3t_evict_lim, node/state_disk3_stx.tl)
    Kid,               // the build child's export dedup (node/state_disk3_kid.tl d3c_export)
    Load,              // a loaded write set's code (node/state_disk3_kid.tl ovl_load)
    // node/state_disk3_xe.tl's sites
    Fill,
    Rel,
    XeCommit,
    Fv,
    Evall,
    Fold,              // a forked child's read folded (node/state_disk3_kid.tl d3c_fold)
}
const D3_E_NORD = 92;              // a forked process's state call without a reader slot (d3_rd)

var d3_ready: u64;
var d3_pid: u64;                   // the process that opened the store
var d3_store: u64;                 // 1: a store is open
var d3_inblk: u64;                 // 1: a block is open
var d3_number: BlockNum;                // the open block's (last stacked) number
var d3_first: BlockNum;                 // the first block of the open stack
var d3_ovopen: u64;                // 1: ovl_open positioned the state, no seal yet
var d3_root_ok: u64;               // 1: d3_root is the root of the state as it stands
unitless d3_root_ok "a 1/0 flag that d3_root holds the state's current root, not a root";
var d3_root: [u8; 32];
var d3_head: [u8; 32];             // the committed head's digest (ovl_head)
var d3_kempty: [u8; 32];           // keccak("")
var d3_eroot: [u8; 32];            // the empty trie's root, keccak(0x80)
var d3_tmp: [u8; 512];
var d3_ab: [u8; 112];              // v3t_aget's out
var d3_ab2: [u8; 112];
var d3_v2a: [u8; 256];             // v2_account's record (136) and scratch
var d3_sv: [u8; 32];
var d3_sk: [u8; 32];
var d3_sv2: [u8; 32];
// per overlay slot
var d3_dig: [u8; 33280];           // 32 per slot: its digest
var d3_oroot: [u8; 33280];         // 32 per slot: its root
var d3_oroot_ok: [u64; 1040];
unitless d3_oroot_ok "per overlay slot a 1/0 flag that its root word is kept, not a root";
var d3_onum: [BlockNum; 1040];          // its block number (the last of its stack)
var d3_ofirst: [BlockNum; 1040];
// codes
var d3_cix: u64;
var d3_cent: u64;
var d3_cb: u64;
@range(524288) var d3_cn: u64;
var d3_cbn: u64;
var d3_cstamp: u64;
// genesis lines (before the store opens: only the alloc root needs them)
var d3_ga: u64;
var d3_gs: u64;
@capacity(65536, fatal) var d3_gan: u64;
@capacity(1048576, fatal) var d3_gsn: u64;
var d3_gen: u64;                   // 1 until the genesis load is sealed
// the state-bloat alias (node/state_full.tl's sf_al_*)
var d3_al_on: u64;
var d3_al_sealed: u64;
var d3_al_from: [u8; 32];
var d3_al_to: [u8; 32];
// One root per block (docs/engine/disk3.md 3): the sealed slots whose
// rooted batch v2 keeps as an unfinalized layer, bottom first; a chain from
// the committed head (d3_kept[0]'s parent is the head, each next one's the
// one before), so v2's kept layers are always a prefix of some path.
var d3_kept: [u64; 64];
@range(64) var d3_nk: u64;
var d3_stg: u64;                   // 1: v2's staged batch is the open block's alone, rooted, over the kept chain
var d3_n_keeps: u64;
var d3_n_kfin: u64;
var d3_n_kpops: u64;
// counters
var d3_n_roots: Len;
var d3_n_cached: u64;
var d3_n_commits: u64;
var d3_n_fills_a: u64;
var d3_n_fills_s: u64;
var d3_n_store_a: u64;           // execution-time misses read from the store (no side or hot answer)
var d3_n_store_s: u64;
var d3_ns_store: u64;            // ns those store reads took on this process (r3s_now around each)
var d3_n_evict: u64;
var d3_mib: u64;
var d3_envpath: [u8; 32] = "/proc/self/environ";
var d3_key: [u8; 16] = "TL_V3_RT_MIB=";
var d3_spk: [u8; 16] = "TL_SPLITVAL=";
var d3_pwk: [u8; 16] = "TL_V2_PREWRITE=";
var d3_hck: [u8; 16] = "TL_D3H_CHECK=";
var d3_mkk: [u8; 16] = "TL_D3_MERGE_K=";
var d3_ppk: [u8; 16] = "TL_V3_RT_POP=";
var d3_shk: [u8; 16] = "TL_D3_SHINT=";
var d3_sdk: [u8; 16] = "TL_V3_RT_SEED=";
var d3_fdk: [u8; 16] = "TL_D3H_FEED=";
var d3_fkk: [u8; 16] = "TL_D3HF_KEEP=";
var d3_cfk: [u8; 16] = "TL_D3_CFUSE=";
var d3_dwk: [u8; 16] = "TL_D3H_WAIT=";
var d3_evk: u64;                   // tests (tests/d3_canary.tl d3t_sizes, TL_D3_EVK=k): only every k-th idle over budget evicts (its nonce sync first); 0 in a node
var d3_evn: u64;
var d3_rslot: u64;                 // the v2 reader slot reserved for the split mempool process (v2e_reserve's id + 1, 0 none)
var d3_sxk: [u8; 16] = "TL_D3R_SXOWN=";
var d3_sxown: u64;                 // 1: that slot never reads a shared index bank (node/state_disk3_rd.tl d3r_start, node/state_disk3_stx.tl d3x_sx_min)
var d3_envb: [u8; 131072];
var d3_m_store: [u8; 48] = "\nstate_disk3: no store (the F line) opened\n";
var d3_m_fork: [u8; 56] = "\nstate_disk3: a forked process wrote the state\n";
var d3_m_nord: [u8; 80] = "\nstate_disk3: a forked process read the state with no reader slot: pid ";
var d3_m_pre: [u8; 64] = "\nstate_disk3: a storage check needs slot preimages\n";
var d3_m_rc: [u8; 32] = "state_disk3: store call ";
var d3_m_ev: [u8; 32] = "state_disk3: evicted ";
// The record table's budget at open: TL_V3_RT_MIB, else lib/layout.tl's
// d3tab budget (ly_budget), from the memory cgroup's limit.
var d3_cgp: [u8; 4096];            // a path (NUL-terminated)
// TL_D3_MEM: a "state_disk3 mem" line every that many idle passes between
// blocks (default 64; 0 none): r3's workers' trie nodes in use (summed and
// the largest worker's), the record table's entries, the stager's ring not
// taken yet and given back, so a run's log shows what grows.
var d3_memk: [u8; 16] = "TL_D3_MEM=";
var d3_memev: u64;
var d3_memn: u64;
var d3_m_mem: [u8; 32] = "state_disk3 mem: r3 MiB ";
var d3_m_mem1: [u8; 16] = " max ";
var d3_m_mem8: [u8; 16] = " resident max ";
var d3_m_mem2: [u8; 16] = " table MiB ";
var d3_m_mem3: [u8; 16] = " ring MiB ";
var d3_m_mem4: [u8; 16] = " freed MiB ";
var d3_m_mem6: [u8; 16] = " pinned ";
var d3_m_mem7: [u8; 16] = " skipped ";
// L's store stages, ns so far (d3_lt; the memory line's "state_disk3 L:"
// line): 0 d3x_pre (the view moved on at a block's begin), 1 d3x_build
// (a kept slot's stager entry), 2 d3x_reclaim, 3 d3s_commit1 (the record
// table's commit), 4 d3hf_step (the nonce feeder's window), 5 unused, 6
// d3_commit_to (the commit, d3_idle included)
var d3_lns: [u64; 8];
var d3_m_lt: [u8; 128] = "state_disk3 L: commits=| pre_us=| build_us=| reclaim_us=| c1_us=| hf_us=| x_us=| commit_us=|";
var d3_m_lt2: [u8; 128] = " views=| view_us=| sxi=| sxf=| sxb=| ld0_us=| ldm_us=| ldi_us=| sxpub=| sxskip=| hfb=| hfk=| hfr=| minflt=| majflt=| pop_mib=|";
var d3_m_mem5: [u8; 16] = " budget MiB ";
// the stager's counters on the node's log after the mem line (its
// "stx built=" line, node/state_disk3_stx.tl d3x_report)
var d3_m_stx: [u8; 16] = "state_disk3 ";

// --- small helpers ---------------------------------------------------------------

@total @span(m, n) fn d3_say(m: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 256 fuel 256 {
        let c = load8(m + i);
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

@halts("halt primitive: stops the process") fn d3_die(code: u64) -> ! {
    if code == 89 {
        d3_say(bufaddr(d3_m_store), 48);
    }
    if code == 93 {
        d3_say(bufaddr(d3_m_fork), 56);
    }
    if code == 97 {
        d3_say(bufaddr(d3_m_pre), 64);
    }
    flush();
    exit(code);
    return 0;
}

// rc of store call tag: a message and exit 90 + rc % 10.
@halts("unreviewed") fn d3_rc(rc: u64, tag: u64) -> u64 {
    if rc != 0 {
        flush();
        d3_say(bufaddr(d3_m_rc), 32);
        put_num(tag);
        put(' ');
        put('r');
        put('c');
        put(' ');
        put_num(rc);
        put(10);
        flush();
        d3_die(90 + rc % 10);
    }
    return 0;
}

// /proc/self/environ into d3_envb: the bytes read, at most D3_ENVB.
fn d3_env_read() -> u64 {
    let i = 0;
    while i < 18 fuel 18 {
        d3_cgp[i] = d3_envpath[i];
        i = i + 1;
    }
    d3_cgp[18] = 0;
    return d3_slurp(mpt_sl(bufaddr(d3_envb), D3_ENVB, 0, D3_ENVB), D3_ENVB);
}

// the world seam: thin syscall wrappers a simulation world replaces
world state_disk3_os { env: d3_slurp; disk: d3_punch; }

@trusted("raw syscalls: open(2) O_RDONLY of the path in its own 4096-byte d3_cgp (its callers end it with a NUL inside it), read(2) into the caller's cap-byte span dst at most cap bytes in all, close(2); returns the bytes read, at most cap") @span(dst, cap) fn d3_slurp(dst: u64, cap: u64) -> u64 {
    let fd = syscall6(2, bufaddr(d3_cgp), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let k = 0;
    let t = 0;
    while t < 64 && k < cap fuel 65 {
        let r = syscall6(0, fd, dst + k, cap - k, 0, 0, 0);
        if r == 0 || slt(r, 0) == 1 || r > cap - k {
            break;
        }
        k = k + r;
        t = t + 1;
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return k;
}

@trusted("raw syscall: madvise(p, n, MADV_REMOVE) of the caller's n-byte span p, which its callers take from a shared anonymous mapping (the nonce tables, node/state_disk3_hot.tl d3h_tab; page-aligned ranges of the stager's byte ring, node/state_disk3_stx.tl d3x_span): only those pages are freed, and they read back as zeros in every process that maps them") @span(p, n) fn d3_punch(p: u64, n: u64) -> u64 {
    syscall6(28, p, n, 9, 0, 0, 0);
    return 0;
}

// TL_V3_RT_MIB from the environment, in [1, D3_MAX_MIB], else the budget
// lib/layout.tl gives the record table (ly_budget LY_M_D3TAB: 8192 MiB,
// or under a memory cgroup a sixth of its limit when that is less, at
// least 1024), kept for the startup line.
fn d3_env_mib() -> u64 {
    return ly_mem_use(LY_M_D3TAB, d3_env_num(bufaddr(d3_key), 13, ly_budget(LY_M_D3TAB), 1));
}

// Between blocks, every d3_memev passes: the "state_disk3 mem" line.
fn d3_memline() -> u64 {
    if d3_memev == 0 {
        return 0;
    }
    d3_memn = wadd(d3_memn, 1);
    if d3_memn < d3_memev {
        return 0;
    }
    d3_memn = 0;
    let sum = 0;
    let mx = 0;
    let rx = 0;
    if d3s_up == 1 && d3s_inl == 0 {
        let w = 0;
        while w < d3s_nw && w < 16 fuel 16 {
            let u = r3_wstat(w, 7);
            sum = wadd(sum, u);
            if u > mx {
                mx = u;
            }
            if r3_wstat(w, 23) > rx {
                rx = r3_wstat(w, 23);
            }
            w = w + 1;
        }
    }
    d3_say(bufaddr(d3_m_mem), 32);
    put_num(sum / 8192);
    d3_say(bufaddr(d3_m_mem1), 16);
    put_num(mx / 8192);
    d3_say(bufaddr(d3_m_mem8), 16);
    put_num(rx / 8192);
    d3_say(bufaddr(d3_m_mem2), 16);
    put_num(wadd(wmul(v3t_stat(0), V3T_AE), wmul(v3t_stat(1), V3T_SE)) / 1048576);
    d3_say(bufaddr(d3_m_mem5), 16);
    put_num(d3_mib);
    d3_say(bufaddr(d3_m_mem3), 16);
    put_num(d3x_stat(16) / 1048576);
    d3_say(bufaddr(d3_m_mem4), 16);
    put_num(d3x_stat(15) / 1048576);
    d3_say(bufaddr(d3_m_mem6), 16);
    put_num(wadd(v3t_stat(12), v3t_stat(13)));
    d3_say(bufaddr(d3_m_mem7), 16);
    put_num(v3t_stat(14));
    put(10);
    d3_ltline();
    flush();
    if d3x_stat(0) == 1 {
        d3_say(bufaddr(d3_m_stx), 16);
        d3x_report();
    }
    return 0;
}

// Stage i's ns since t0 added (d3_lns).
fn d3_lt(i: u64, t0: u64) -> u64 {
    if i < 8 {
        d3_lns[i] = wadd(d3_lns[i], wsub(r3s_now(), t0));
    }
    return 0;
}

fn d3_ltline() -> u64 {
    let k = 0;
    let i = 0;
    while k < 8 fuel 8 {
        while i < 128 && d3_m_lt[i] != '|' fuel 128 {
            put(d3_m_lt[i]);
            i = i + 1;
        }
        if i < 128 {
            i = i + 1;
        }
        if k == 0 {
            put_num(d3_n_commits);
        } else {
            put_num(d3_lns[k - 1] / 1000);
        }
        k = k + 1;
    }
    // the view advances (state_disk2_rd.tl), the shared index's counters
    // (store/v2.tl v2sx_stat), the nonce feeder's, and this process's minor
    // and major faults so far (/proc/<pid>/stat fields 10 and 12: over
    // commits=, the faults a block), and the record table's MiB populated
    k = 0;
    i = 0;
    while k < 16 fuel 16 {
        while i < 128 && d3_m_lt2[i] != '|' fuel 128 {
            put(d3_m_lt2[i]);
            i = i + 1;
        }
        if i < 128 {
            i = i + 1;
        }
        let v = 0;
        if k < 2 {
            v = sd2r_stat(k);
        } else if k < 5 {
            v = v2sx_stat(k - 2);
        } else if k < 8 {
            v = v2sx_stat(k + 2);
        } else if k < 10 {
            v = v2sx_stat(k - 4);
        } else if k == 10 {
            v = d3hf_nb;
        } else if k == 11 {
            v = d3hf_nk;
        } else if k == 12 {
            v = d3hf_nr;
        } else if k == 13 {
            v = d3x_pfld(d3_getpid(), 10);
        } else if k == 14 {
            v = d3x_pfld(d3_getpid(), 12);
        } else {
            v = v3t_stat(15) / 1048576;
        }
        put_num(v);
        k = k + 1;
    }
    put(10);
    return 0;
}

// The number after key (kn bytes, its '=' included) in the environment,
// in [lo, D3_MAX_MIB], else dflt.
@span(key, 16) fn d3_env_num(key: u64, kn: u64, dflt: u64, lo: u64) -> u64 {
    let n = d3_env_read();
    if n > D3_ENVB || kn > 16 {
        return dflt;
    }
    let i = 0;
    let prev = 0;
    while i < n && i < D3_ENVB fuel 131073 {
        if prev == 0 {
            let k = 0;
            let ok = 1;
            while k < kn && ok == 1 fuel 17 {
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
                while it < 9 fuel 9 {
                    it = it + 1;
                    if q2 >= n || q2 >= D3_ENVB || v > D3_MAX_MIB {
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
                if got == 1 && v >= lo && v <= D3_MAX_MIB {
                    return v;
                }
                return dflt;
            }
        }
        prev = d3_envb[i];
        i = i + 1;
    }
    return dflt;
}

// getpid(2) (store/r3_sys.tl r3s_getpid).
fn d3_getpid() -> u64 {
    return r3s_getpid();
}

@once fn d3_init() -> u64 {
    if d3_ready == 1 {
        return 0;
    }
    d3_mib = d3_env_mib();
    d3_memev = d3_env_num(bufaddr(d3_memk), 10, 64, 0);
    // TL_V3_RT_POP=0 (tests, A/B): the table's pages fault in as touched;
    // 2: the account and slot slabs present to their budgets at the open
    let pp = d3_env_num(bufaddr(d3_ppk), 13, 1, 0);
    if pp == 0 {
        v3t_nopop = 1;
    }
    if pp == 2 {
        v3t_set_popall();
    }
    // TL_D3_SHINT=0: no write-back hints (d3_slot_hinted)
    d3_shint_on = d3_env_num(bufaddr(d3_shk), 12, 1, 0);
    // TL_V3_RT_SEED=n (tests, 1..2^20): the record table's index hash
    // seed pinned, so a run repeats its layout; else drawn at random
    let sd = d3_env_num(bufaddr(d3_sdk), 14, 0, 1);
    if sd != 0 {
        st_seed_pin(sd);
    }
    v3t_init(d3_mib);
    st_keccak256(bufaddr(d3_kempty), 0, bufaddr(d3_kempty));
    st_kempty = bufaddr(d3_kempty);
    d3_eroot[0] = 128;
    st_keccak256(bufaddr(d3_eroot), 1, bufaddr(d3_eroot));
    d3_cix = v3t_shm(D3_CIXB);
    d3_cent = v3t_shm(D3_CEB);
    // shared, as the index and the entries: the split mempool process
    // reads codes the node cached (node/state_disk3_rd.tl)
    d3_cb = v3t_shm(D3_CBYTES);
    d3_ga = mpt_block(D3_GAB, 1);
    d3_gs = mpt_block(D3_GSB, 1);
    d3_gen = 1;
    sr_init();
    d3_pid = d3_getpid();
    d3_ready = 1;
    return 0;
}

// A state write in a process other than the store's owner (a fork) halts:
// the record table is shared memory, one writer.
fn d3_owner() -> u64 {
    if d3_store == 1 && d3_getpid() != d3_pid {
        return d3_die(93);
    }
    return 0;
}

@span(return, 32) fn d3_digp(x: u64) -> u64 {
    if x >= D3_OV {
        exit(95);
    }
    return mpt_sl(bufaddr(d3_dig), 33280, x * 32, 32);
}

@span(return, 32) fn d3_orootp(x: u64) -> u64 {
    if x >= D3_OV {
        exit(95);
    }
    return mpt_sl(bufaddr(d3_oroot), 33280, x * 32, 32);
}

// The sealed slot with digest d32, or D3_NONE.
@span(d32, 32) fn d3_find(d32: u64) -> u64 {
    let x = 0;
    while x < D3_OV fuel D3_OV {
        if v3t_state(x) == 2 && v3t_eq32(d3_digp(x), 32, 0, d32, 32, 0) == 1 {
            return x;
        }
        x = x + 1;
    }
    return D3_NONE;
}

// --- codes ------------------------------------------------------------------------

@span(return, D3_CE) fn d3_ce(i: u64) -> u64 {
    if d3_cent == 0 || i == 0 || i > D3_CMAX {
        exit(95);
    }
    return mpt_sl(d3_cent, D3_CEB, (i - 1) * D3_CE, D3_CE);
}

@span(return, 8) fn d3_cixc(h: u64) -> u64 {
    if d3_cix == 0 {
        exit(95);
    }
    return mpt_sl(d3_cix, D3_CIXB, (h % D3_CCELLS) * 8, 8);
}

// The code entry of hash, or 0.
@span(hash, 32) fn d3_cfind(hash: CodeHash) -> u64 {
    let h = load64(hash);
    let n = 0;
    while n < D3_CCELLS fuel D3_CCELLS {
        let c = v3t_r(d3_cixc(wadd(h, n)), 8, 0);
        if c == 0 {
            return 0;
        }
        if v3t_eq32(d3_ce(c), D3_CE, 0, hash, 32, 0) == 1 {
            return c;
        }
        n = n + 1;
    }
    return 0;
}

// len bytes of the code area at off.
@span(return, len) fn d3_cbytes(off: Off, len: u64) -> u64 {
    if d3_cb == 0 {
        exit(95);
    }
    return mpt_sl(d3_cb, D3_CBYTES, off, len);
}

// The bytes of code entry c (its length in v3t_r(d3_ce(c), D3_CE, 40)).
fn d3_cptr(c: u64) -> u64 {
    let e = d3_ce(c);
    return d3_cbytes(v3t_r(e, D3_CE, 32), v3t_r(e, D3_CE, 40));
}

// The caller's buffer of n bytes at p (node/iface.tl's calls pass roots,
// digests and paths as raw addresses; 0 is checked before this).
@trusted("p is a caller's buffer of n bytes: a 32-byte root or digest the node passes, a NUL-terminated path read only up to its NUL, or the write-set buffer of n bytes ovl_dump and ovl_load are given") @span(return, n) fn d3_raw(p: u64, n: u64) -> u64 {
    return p;
}

// Code (len bytes at p, hash) cached: its entry (the one there if any).
// stored: 1 when the store holds it. The cache is shared memory with the
// record table's one writer (o: store/v3_rt.tl v3t_own).
@span(hash, 32, p, len) fn d3_cadd(o: V3Own, hash: CodeHash, p: u64, len: Len, stored: u64) -> u64 {
    let f = d3_cfind(hash);
    if f != 0 {
        if stored == 1 {
            let e0 = d3_ce(f);
            v3t_w(e0, D3_CE, 48, v3t_r(e0, D3_CE, 48) | 1);
        }
        return f;
    }
    if d3_cn >= D3_CMAX || len > D3_CODE_CAP || d3_cbn > D3_CBYTES - D3_CODE_CAP {
        return d3_die(95);
    }
    let h = load64(hash);
    let n = 0;
    let cell = D3_NONE;
    while n < D3_CCELLS fuel D3_CCELLS {
        if v3t_r(d3_cixc(wadd(h, n)), 8, 0) == 0 {
            cell = wadd(h, n);
            break;
        }
        n = n + 1;
    }
    if cell == D3_NONE {
        return d3_die(95);
    }
    d3_cn = d3_cn + 1;
    let c = d3_cn;
    let e = d3_ce(c);
    v3t_cp32(e, D3_CE, 0, hash, 32, 0);
    v3t_w(e, D3_CE, 32, d3_cbn);
    v3t_w(e, D3_CE, 40, len);
    v3t_w(e, D3_CE, 48, stored);
    v3t_w(e, D3_CE, 56, 0);
    rlp_copy_from(d3_cbytes(d3_cbn, len), len, 0, p, len, 0, len);
    d3_cbn = wadd(d3_cbn, (len + 7) / 8 * 8);
    v3t_w(d3_cixc(cell), 8, 0, c);
    return c;
}

// The store's reads: through the reader view (node/state_disk2_rd.tl's
// sd2r_*: a read that met a page freed under it runs again after an
// advance) while the stager owns the store (node/state_disk3_stx.tl).
@span(addr, 20, dst, 136) fn d3_v2_account(addr: u64, dst: u64) -> u64 {
    if d3x_on == 1 {
        return sd2r_account(addr, dst);
    }
    return v2_account(addr, dst);
}

@span(addr, 20, slot, 32, out, 32) fn d3_v2_slot(addr: u64, slot: u64, out: u64) -> u64 {
    if d3x_on == 1 {
        return sd2r_slot(addr, slot, out);
    }
    return v2_slot(addr, slot, out);
}

@span(hash, 32, dst, cap) fn d3_v2_code(hash: CodeHash, dst: u64, cap: u64) -> u64 {
    if d3x_on == 1 {
        return sd2r_code(hash, dst, cap);
    }
    return v2_code(hash, dst, cap);
}

// The committed head's root: the store's, or with the stager the root of
// the last block handed to it.
@span(out32, 32) fn d3_head_root(out32: u64) -> u64 {
    if d3x_on == 1 {
        return d3x_head_root(out32);
    }
    return v2_root(out32);
}

// The store's own root (tests' eng_root: with the stager, once it took
// every block handed to it).
@span(out32, 32) fn d3_store_root(out32: u64) -> u64 {
    if d3x_on == 1 {
        return d3x_store_root(out32);
    }
    return v2_root(out32);
}

// Blocks finalized from their kept roots (tests' eng_kept_fast): v2's, or
// the entries handed to the stager from a keep.
fn d3_kept_fins() -> u64 {
    if d3x_on == 1 {
        return d3x_n_kpub;
    }
    return v2u_stat(1);
}

// The code with hash from the cache, else the store: its entry, or 0.
@span(hash, 32) fn d3_code_get(hash: CodeHash) -> u64 {
    let c = d3_cfind(hash);
    if c != 0 || d3_store == 0 {
        return c;
    }
    // the store's bytes land in the shared cache: the owner's only
    let o = v3t_own(D3Site.Code);
    if d3_cn >= D3_CMAX || d3_cbn > D3_CBYTES - D3_CODE_CAP {
        return d3_die(95);
    }
    let dst = d3_cbytes(d3_cbn, D3_CODE_CAP);
    let n = d3_v2_code(hash, dst, D3_CODE_CAP);
    if n == 0 {
        return 0;
    }
    if n > D3_CODE_CAP + 1 {
        return d3_die(96);
    }
    // the bytes are already in place: add them as they lie
    return d3_cadd(o, hash, dst, n - 1, 1);
}

// --- entries ----------------------------------------------------------------------

// The record table's entry of addr20, filled from the store on a miss.
@span(addr20, 20) fn d3_acct(addr20: u64) -> u64 {
    let e = v3t_afind(addr20);
    if e != 0 {
        return e;
    }
    // a miss fills the shared table: the owner's only (a forked process
    // halts here, exit 92, before it reads the store)
    let o = v3t_own(D3Site.Acct);
    d3_n_fills_a = wadd(d3_n_fills_a, 1);
    let b = bufaddr(d3_v2a);
    let found = 0;
    if d3_store == 1 {
        // admission's prefetch (node/state_disk3_pfb.tl), else the store
        let r = d3pf_side_acct(addr20, mpt_sl(b, 256, 0, 136));
        if r != 0 {
            return d3_afill_rec(o, addr20, r - 1);
        }
        d3_n_store_a = wadd(d3_n_store_a, 1);
        let t0 = r3s_now();
        found = d3_v2_account(addr20, mpt_sl(b, 256, 0, 136));
        d3_ns_store = wadd(d3_ns_store, wsub(r3s_now(), t0));
    }
    return d3_afill_rec(o, addr20, found);
}

// Fill addr20's entry (not in the table) from v2_account's answer: found
// 1 and its record in d3_v2a, else absent. The miss path above and the
// prefetch (node/state_disk3_pfb.tl, from v3p_out_acct's record, the same
// contract) both fill through here, so a prefetched entry is the one a
// miss would make.
@span(addr20, 20) fn d3_afill_rec(o: V3Own, addr20: u64, found: u64) -> u64 {
    let b = bufaddr(d3_v2a);
    if found == 1 {
        // nonce @0, balance @8, code hash @40, storage root @72, cc @104
        let ch = mpt_sl(b, 256, 40, 32);
        if v3t_zero(ch) == 1 {
            v3t_cp32(b, 256, 40, bufaddr(d3_kempty), 32, 0);
        }
        let srne = 2;
        if v3t_eq32(b, 256, 72, bufaddr(d3_eroot), 32, 0) == 1 {
            srne = 1;
        }
        return v3t_afill(o, addr20, 1, v3t_r(b, 256, 0), mpt_sl(b, 256, 8, 32), ch, mpt_sl(b, 256, 104, 32), srne);
    }
    let z = mpt_sl(b, 256, 160, 32);
    v3t_z32(z, 32, 0);
    return v3t_afill(o, addr20, 0, 0, z, bufaddr(d3_kempty), z, 1);
}

// v2_account's record buffer (136 bytes) d3_afill_rec reads.
@span(return, 136) fn d3_v2rec() -> u64 {
    return mpt_sl(bufaddr(d3_v2a), 256, 0, 136);
}

// 1 when a slot of account entry a not in the table must be read from the
// store (the account is committed and its committed storage is not
// empty, or xe holds the account: an xe-owned entry's committed fields are
// stale, node/state_disk3_xe.tl), else its value is zero: the miss path and
// the prefetch both ask.
fn d3_scold(a: u64) -> u64 {
    if d3_store == 1 && ((v3t_r(v3t_a(a), V3T_AE, 80) == 1 && v3t_asrne(a) != 1) || v3t_xo_a(a) == 1) {
        return 1;
    }
    return 0;
}

// The entry of (addr20, slot32), filled from the store on a miss.
// d3_slot, from exec's hint (node/iface.tl if_shint: the handle of the
// entry its read found, store/v3_rt.tl v3t_hs) when no eviction pass ran
// since and the entry is a live one of this key (v3t_hs_key); TL_D3_SHINT=0
// never gives or takes one, TL_D3H_CHECK=1 compares a taken hint with the
// lookup.
var d3_shint_on: u64;
var d3_n_shint: u64;               // hints taken
var d3_n_shint_miss: u64;          // hints given that no longer held
@span(addr20, 20, slot32, 32) fn d3_slot_hinted(addr20: u64, slot32: u64) -> u64 {
    let h = if_shint;
    if_shint = 0;
    if h != 0 && d3_shint_on == 1 {
        let e = v3t_hs_key(h, addr20, slot32);
        if e != 0 {
            if d3h_check == 1 && v3t_sfind(addr20, slot32) != e {
                exit(75);
            }
            d3_n_shint = wadd(d3_n_shint, 1);
            return e;
        }
        d3_n_shint_miss = wadd(d3_n_shint_miss, 1);
    }
    return d3_slot(addr20, slot32);
}

@span(addr20, 20, slot32, 32) fn d3_slot(addr20: u64, slot32: u64) -> u64 {
    let s = v3t_sfind(addr20, slot32);
    if s != 0 {
        return s;
    }
    let o = v3t_own(D3Site.Slot);
    let a = d3_acct(addr20);
    d3_n_fills_s = wadd(d3_n_fills_s, 1);
    let v = bufaddr(d3_sv);
    v3t_z32(v, 32, 0);
    if d3_scold(a) == 1 {
        // the expiring-nonce ring and seen set answer their misses
        // (node/state_disk3_hot.tl), else the store
        // (node/state_disk3_hot.tl), else admission's prefetch
        // (node/state_disk3_pfb.tl), else the store
        if d3h_answer(addr20, slot32, v) == 0 {
            if d3pf_side_slot(addr20, slot32, v) == 0 {
                d3_n_store_s = wadd(d3_n_store_s, 1);
                let t0 = r3s_now();
                d3_v2_slot(addr20, slot32, v);
                d3_ns_store = wadd(d3_ns_store, wsub(r3s_now(), t0));
            }
        }
        // the Nonce owner's hashed key, when the miss answer computed it,
        // cached in the entry (staging and r3 then hash nothing)
        if d3h_hk_of(slot32) == 1 {
            return v3t_sfill_h(o, a, addr20, slot32, v, d3h_hkbuf());
        }
    }
    return v3t_sfill(o, a, addr20, slot32, v);
}

// The newest pending block of the current position: the open block, else
// the sealed tip (V3T_NONE: the committed head). Every walk of the path
// starts here (a walk from the open block alone missed the sealed path
// below a position with no block open).
fn d3_top() -> u64 {
    let x = v3t_open_slot();
    if x == V3T_NONE {
        return v3t_tip_slot();
    }
    return x;
}

// A write: the root no longer holds, nor the staged batch.
@total fn d3_wrote() -> u64 {
    d3_root_ok = 0;
    d3_wv = wadd(d3_wv, 1);
    d3_stg = 0;
    // a block the pipeline deferred, written after its close
    // (node/state_disk3_pipe.tl)
    d3p_wrote();
    return 0;
}

// Kept layers popped until j are left.
fn d3_kpop_to(j: u64) -> u64 {
    if d3x_on == 1 {
        // the stager's built entries of the popped slots cut (no v2 layer
        // holds them: node/state_disk3_stx.tl)
        if d3_nk > j && j < 64 {
            let kx = d3_kept[j];
            if kx < D3_OV {
                d3x_cut(d3x_kq[kx]);
            }
            d3_n_kpops = wadd(d3_n_kpops, d3_nk - j);
            d3_nk = j;
        }
        return 0;
    }
    let it = 0;
    while d3_nk > j && d3_nk > 0 && it < 64 fuel 64 {
        // admission's prefetches of its keys refused from now on
        v3p_note_pop();
        d3_rc(v2_unfin_pop(), 7);
        d3_nk = d3_nk - 1;
        d3_n_kpops = wadd(d3_n_kpops, 1);
        it = it + 1;
    }
    return 0;
}

// How many kept slots, from the bottom, are on the current path.
fn d3_kprefix() -> u64 {
    let j = 0;
    while j < d3_nk && j < 64 fuel 64 {
        if v3t_onpath(d3_kept[j]) == 0 {
            return j;
        }
        j = j + 1;
    }
    return j;
}

// The open block or halt (writes outside a block are a bug of the caller).
fn d3_need_block() -> u64 {
    if d3_inblk == 0 || v3t_open_slot() == V3T_NONE {
        return 1;
    }
    return 0;
}

// st_touch: an absent account made (nonce 0, balance 0, empty code, no
// commitment) before a write that needs it.
fn d3_touch(e: u64) -> u64 {
    if v3t_aexists(e) == 1 {
        return 0;
    }
    let z = bufaddr(d3_sv2);
    v3t_z32(z, 32, 0);
    return d3s_aput(e, 1, 0, z, bufaddr(d3_kempty), z);
}

// --- the iface: reads --------------------------------------------------------------

// Every state call dispatches here first (bk_state_*, state_checkpoint,
// state_revert, state_root, admission's prefetch). The record table's owner
// (store/v3_rt.tl v3t_isown: one load of its MADV_WIPEONFORK handle, as
// st_fork_rd's load before) runs the backend: 0. A forked process never
// does: its probes write the owner's seqlock words (v3t_aget's referenced
// bit), its misses insert into the owner's index and slabs (v3t_afill,
// v3t_sfill: a fill racing the owner's inserts or eviction corrupts them),
// its code misses append to the shared code cache, and its reads see the
// owner's open block mid-change. It reads as a forked reader instead
// (node/state_disk3_rd.tl: committed values at a pinned view, misses
// through the v2 reader slot reserved for it, never inserting): 1, when it
// holds that slot (the split mempool process, st_fork_rd 3 there, claims it
// at its first call: v3t_rdhold_set, a word its own children see zero);
// any other forked process (a build child, a recovery, parallel or verifier
// worker, a front worker, the mempool process's own children) halts here
// (exit 92) before it touches the table.
fn d3_rd() -> u64 {
    if v3t_isown() == 1 {
        return 0;
    }
    if v3t_rdheld() == 1 {
        return 1;
    }
    if st_fork_rd != 3 || d3r_on != 0 {
        return d3_nord();
    }
    d3r_mp = 1;
    d3r_start(d3_rslot);
    v3t_rdhold_set();
    return 1;
}

@halts("halt primitive: stops the process") fn d3_nord() -> ! {
    flush();
    d3_say(bufaddr(d3_m_nord), 80);
    put_num(d3_getpid());
    put(10);
    flush();
    exit(D3_E_NORD);
    return 1;
}

// Fork hygiene (node/val_harness.tl vh_fork_idle): on 1, forks of children
// that read no state follow (the split mempool process's RPC front workers
// and sender recovery workers). No trie pool here; the mempool process
// claims its reader slot first (d3_rd), so they inherit no claim and halt
// (92) if they ever read the state.
fn mm_fork_idle(on: u64, a: u64, n: u64) -> u64 {
    if on == 1 && st_fork_rd == 3 && v3t_isown() == 0 {
        d3_rd();
    }
    return 0;
}

@unspecced("if_nonce is the account nonce the disk3 store holds: no term names a stored record") @span(addr20, 20, bal32, 32, codehash32, 32) fn bk_state_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_account(addr20, bal32, codehash32);
    }
    let e = d3_acct(addr20);
    let b = bufaddr(d3_ab);
    v3t_aget(e, b);
    if v3t_r(b, 112, 0) == 0 {
        if_nonce = 0;
        v3t_z32(bal32, 32, 0);
        v3t_cp32(codehash32, 32, 0, bufaddr(d3_kempty), 32, 0);
        return IfRes.Ok;
    }
    if_nonce = v3t_r(b, 112, 8);
    v3t_cp32(bal32, 32, 0, b, 112, 16);
    v3t_cp32(codehash32, 32, 0, b, 112, 48);
    return IfRes.Ok;
}

// A cache prefetch ahead of a read of slot slot32 of addr20 (node/iface.tl;
// stage 0 the record table's home index bucket, 1 the entry its cell names
// and the other bucket when the home spilled): a hint, in
// the table's owner only.
@span(addr20, 20, slot32, 32) fn bk_state_sprefetch(addr20: u64, slot32: u64, stage: u64) -> u64 {
    if d3_ready == 0 || d3_rd() == 1 {
        return 0;
    }
    return v3t_sprefetch(addr20, slot32, stage);
}

@span(addr20, 20, slot32, 32, out32, 32) fn bk_state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_sload(addr20, slot32, out32);
    }
    let s = d3_slot(addr20, slot32);
    v3t_sget(s, out32);
    if d3_shint_on == 1 {
        if_shint = v3t_hs(s);
    }
    return IfRes.Ok;
}

@span(codehash32, 32) fn bk_state_code(codehash32: CodeHash) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_code(codehash32);
    }
    if v3t_eq32(codehash32, 32, 0, bufaddr(d3_kempty), 32, 0) == 1 {
        if_code = bufaddr(d3_kempty);
        if_code_len = 0;
        return IfRes.Ok;
    }
    let c = d3_code_get(codehash32);
    if c == 0 {
        if_code = 0;
        if_code_len = 0;
        return IfRes.Invalid;
    }
    if_code = d3_cptr(c);
    if_code_len = v3t_r(d3_ce(c), D3_CE, 40);
    return IfRes.Ok;
}

@span(addr20, 20, out32, 32) fn bk_state_config_commitment(addr20: u64, out32: u64) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_config_commitment(addr20, out32);
    }
    let e = d3_acct(addr20);
    let b = bufaddr(d3_ab);
    v3t_aget(e, b);
    if v3t_r(b, 112, 0) == 0 {
        return v3t_z32(out32, 32, 0);
    }
    v3t_cp32(out32, 32, 0, b, 112, 80);
    return IfRes.Ok;
}

@span(addr20, 20) fn bk_state_exists(addr20: u64) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_exists(addr20);
    }
    return v3t_aexists(d3_acct(addr20));
}

// EIP-7610: 1 when addr20's storage is not empty now (node/iface.tl).
@span(addr20, 20) fn bk_state_has_storage(addr20: u64) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_has_storage(addr20);
    }
    let e = d3_acct(addr20);
    if v3t_aexists(e) == 0 {
        return 0;
    }
    // the slots the pending blocks on the path wrote
    let zeroed = 0;
    let ep = v3t_stamp_new();
    let x = d3_top();
    let n = 0;
    let v = bufaddr(d3_sv);
    while n < 1041 fuel 1041 {
        if x >= D3_OV {
            break;
        }
        let u = v3t_ov_slist(x);
        let k = 0;
        while u != 0 && k < V3T_SVMAX fuel V3T_SVMAX {
            let s = v3t_sv_ent(u);
            if v3t_sacct(s) == e && v3t_stamp(v3t_own(D3Site.Stamp), 2, s, ep) == 1 {
                v3t_sget(s, v);
                if v3t_zero(v) == 0 {
                    return 1;
                }
                zeroed = 1;
            }
            u = v3t_sv_next(u);
            k = k + 1;
        }
        x = v3t_par(x);
        n = n + 1;
    }
    if v3t_awipe(e) != 0 {
        return 0;
    }
    // the committed storage: its root's emptiness, from the store
    let st = v3t_asrne(e);
    if st == 0 {
        st = 1;
        let b = bufaddr(d3_v2a);
        // the stager's store at the committed head (node/state_disk3_stx.tl)
        d3x_sync();
        if d3_store == 1 && v2_account_fin(v3t_aaddr(e), mpt_sl(b, 256, 0, 136)) == 1 {
            if v3t_eq32(b, 256, 72, bufaddr(d3_eroot), 32, 0) == 0 {
                st = 2;
            }
            // a zero root is one a given finalization left unknown
            // (store/v2_wal.tl v2g_fill): the store's slots answer
            if v3t_zero(mpt_sl(b, 256, 72, 32)) == 1 {
                st = 1 + d3_any_stored(v3t_aaddr(e));
            }
        }
        v3t_aset_srne(v3t_own(D3Site.Srne), e, st);
    }
    if st == 1 {
        return 0;
    }
    if zeroed == 0 {
        return 1;
    }
    // every stored slot zeroed by a pending write? The store's slots by
    // hashed key against the zeroed ones'
    return d3_stored_left(e, ep);
}

// 1 when the finalized store holds a slot of addr20 (kept layers popped).
@span(addr20, 20) fn d3_any_stored(addr20: u64) -> u64 {
    d3_kpop_to(0);
    d3x_sync();
    let addr = mpt_sl(bufaddr(d3_tmp), 512, 0, 20);
    rlp_copy_from(addr, 20, 0, addr20, 20, 0, 20);
    v2_slots_iter(addr);
    d3_n_unk = wadd(d3_n_unk, 1);
    return v2_next(bufaddr(d3_sk), bufaddr(d3_sv));
}

var d3_n_unk: u64;                 // storage checks of an unknown stored root

// 1 when account entry e's stored storage holds a slot that no pending
// write on the path (the ones stamped ep, all zero now) zeroed.
fn d3_stored_left(e: u64, ep: u64) -> u64 {
    // the store's slots as finalized: no kept layer of another fork
    d3_kpop_to(0);
    d3x_sync();
    let addr = mpt_sl(bufaddr(d3_tmp), 512, 0, 20);
    rlp_copy_from(addr, 20, 0, v3t_aaddr(e), 20, 0, 20);
    let hs = mpt_sl(bufaddr(d3_tmp), 512, 32, 32);
    let v = bufaddr(d3_sv);
    v2_slots_iter(addr);
    let it = 0;
    while it < 4294967296 fuel 4294967296 {
        if v2_next(bufaddr(d3_sk), v) == 0 {
            return 0;
        }
        v2_next_hs(hs);
        if d3_zeroed_has(e, ep, hs) == 0 {
            return 1;
        }
        it = it + 1;
    }
    return 0;
}

// 1 when a pending write on the path to slot entry of account e with
// hashed key hs was stamped ep (every one stamped ep reads zero).
@span(hs, 32) fn d3_zeroed_has(e: u64, ep: u64, hs: u64) -> u64 {
    let x = d3_top();
    let n = 0;
    while n < 1041 fuel 1041 {
        if x >= D3_OV {
            return 0;
        }
        let u = v3t_ov_slist(x);
        let k = 0;
        while u != 0 && k < V3T_SVMAX fuel V3T_SVMAX {
            let s = v3t_sv_ent(u);
            if v3t_sacct(s) == e && v3t_eq32(v3t_shs(s), 32, 0, hs, 32, 0) == 1 {
                return 1;
            }
            u = v3t_sv_next(u);
            k = k + 1;
        }
        x = v3t_par(x);
        n = n + 1;
    }
    return 0;
}

// --- the iface: writes --------------------------------------------------------------

@refines(rs_set_account, rk_check_all) @span(addr20, 20, bal32, 32, codehash32, 32) fn bk_state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_set_account(addr20, nonce, bal32, codehash32);
    }
    if d3_need_block() == 1 {
        return IfRes.Unavailable;
    }
    let e = d3_acct(addr20);
    let b = bufaddr(d3_ab);
    v3t_aget(e, b);
    d3_wrote();
    return d3s_aput(e, 1, nonce, bal32, codehash32, mpt_sl(b, 112, 80, 32));
}

@refines(rs_sstore, rk_check_all) @span(addr20, 20, slot32, 32, val32, 32) fn bk_state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_sstore(addr20, slot32, val32);
    }
    if d3_need_block() == 1 {
        return IfRes.Unavailable;
    }
    let s = d3_slot_hinted(addr20, slot32);
    let a = v3t_sacct(s);
    let cur = bufaddr(d3_sv);
    v3t_sget(s, cur);
    if v3t_aexists(a) == 1 && v3t_eq32(cur, 32, 0, val32, 32, 0) == 1 {
        return IfRes.Ok;
    }
    d3_wrote();
    d3_touch(a);
    return d3s_sput(s, val32);
}

// The write-back's trie-key offer (exec/tempo.tl tp_hk): not taken here
// (0, so the write-back stops hashing ahead).
@total @span(k32, 32, h32, 32) fn bk_state_hslot_offer(k32: u64, h32: u64) -> u64 {
    return 0;
}

// 1 when entry e exists with exactly this code.
@span(code, code_len) fn d3_code_same(e: u64, code: u64, code_len: Len) -> u64 {
    let b = bufaddr(d3_ab2);
    v3t_aget(e, b);
    if v3t_r(b, 112, 0) == 0 {
        return 0;
    }
    let ch = mpt_sl(b, 112, 48, 32);
    if code_len == 0 {
        return v3t_eq32(ch, 32, 0, bufaddr(d3_kempty), 32, 0);
    }
    let c = d3_cfind(ch);
    if c == 0 || v3t_r(d3_ce(c), D3_CE, 40) != code_len {
        return 0;
    }
    return mem_eq(d3_cbytes(v3t_r(d3_ce(c), D3_CE, 32), code_len), code, code_len);
}

@refines(rs_set_code, rk_check_all) @span(addr20, 20, code, code_len) fn bk_state_set_code(addr20: u64, code: u64, code_len: Len) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_set_code(addr20, code, code_len);
    }
    if d3_need_block() == 1 {
        return IfRes.Unavailable;
    }
    if code_len > D3_CODE_CAP {
        return d3_die(96);
    }
    let e = d3_acct(addr20);
    let ch = mpt_sl(bufaddr(d3_tmp), 512, 320, 32);
    if d3_code_same(e, code, code_len) == 1 {
        v3t_cp32(ch, 32, 0, bufaddr(d3_ab2), 112, 48);
    } else {
        st_keccak256(code, code_len, ch);
    }
    if code_len > 0 {
        d3_cadd(v3t_own(D3Site.Setcode), ch, code, code_len, 0);
    }
    d3_wrote();
    d3_touch(e);
    let b = bufaddr(d3_ab);
    v3t_aget(e, b);
    return d3s_aput(e, 1, v3t_r(b, 112, 8), mpt_sl(b, 112, 16, 32), ch, mpt_sl(b, 112, 80, 32));
}

@refines(rs_set_cc, rk_check_all) @span(addr20, 20, h32, 32) fn bk_state_set_config_commitment(addr20: u64, h32: u64) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_set_config_commitment(addr20, h32);
    }
    if d3_need_block() == 1 {
        return IfRes.Unavailable;
    }
    let e = d3_acct(addr20);
    d3_wrote();
    d3_touch(e);
    let b = bufaddr(d3_ab);
    v3t_aget(e, b);
    return d3s_aput(e, 1, v3t_r(b, 112, 8), mpt_sl(b, 112, 16, 32), mpt_sl(b, 112, 48, 32), h32);
}

@refines(rs_destroy, rk_check_all) @span(addr20, 20) fn bk_state_destroy(addr20: u64) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_destroy(addr20);
    }
    if d3_need_block() == 1 {
        return IfRes.Unavailable;
    }
    let e = d3_acct(addr20);
    if v3t_aexists(e) == 0 {
        return IfRes.Ok;
    }
    d3_wrote();
    return d3s_akill(e, bufaddr(d3_kempty));
}

@refines(rs_checkpoint, rk_check_all) fn state_checkpoint() -> u64 {
    if d3_rd() == 1 {
        return d3r_checkpoint();
    }
    return v3t_checkpoint();
}

@refines(rs_revert, rk_check_all) fn state_revert(cp: u64) -> u64 {
    if d3_rd() == 1 {
        return d3r_revert(cp);
    }
    if d3_inblk == 0 {
        return IfRes.Unavailable;
    }
    if d3s_revert(cp) != 0 {
        return IfRes.Invalid;
    }
    d3_wrote();
    return IfRes.Ok;
}

// --- roots (the W2 seam: docs/engine/disk3.md) --------------------------------------

// Account entry e staged at its visible value: a wipe as a delete (and a
// put when it exists again), else a put; its new code with it.
fn d3_stage_a(e: u64, ep: u64) -> u64 {
    let b = bufaddr(d3_ab);
    v3t_aget(e, b);
    let addr = v3t_aaddr(e);
    let hk = v3t_ahk(e);
    let ex = v3t_r(b, 112, 0);
    if v3t_awipe(e) != 0 {
        d3_rc(v2_del_account_h(addr, hk), 1);
    } else if ex == 0 {
        if v3t_r(v3t_a(e), V3T_AE, 80) == 1 {
            d3_rc(v2_del_account_h(addr, hk), 1);
        }
        return 0;
    }
    if ex == 0 {
        return 0;
    }
    let ch = mpt_sl(b, 112, 48, 32);
    d3_rc(v2_put_account_h(addr, hk, v3t_r(b, 112, 8), mpt_sl(b, 112, 16, 32), ch, mpt_sl(b, 112, 80, 32)), 2);
    let c = d3_cfind(ch);
    if c != 0 {
        let ce = d3_ce(c);
        if (v3t_r(ce, D3_CE, 48) & 1) == 0 && v3t_r(ce, D3_CE, 56) != ep {
            v3t_w(ce, D3_CE, 56, ep);
            let cl = v3t_r(ce, D3_CE, 40);
            d3_rc(v2_put_code(ch, d3_cbytes(v3t_r(ce, D3_CE, 32), cl), cl), 5);
        }
    }
    return 0;
}

// Slot entry s staged at its visible value (zero deletes) when its account
// exists.
fn d3_stage_s(s: u64) -> u64 {
    let a = v3t_sacct(s);
    if v3t_aexists(a) == 0 {
        return 0;
    }
    let v = bufaddr(d3_sv);
    v3t_sget(s, v);
    d3_rc(v2_put_slot_hh(v3t_aaddr(a), v3t_ahk(a), v3t_sslot32(s), v3t_shs(s), v), 3);
    return 0;
}

// The writes of slot x and the slots below it down to (not including) stop
// staged at the current position's values, every key once.
fn d3_stage_path(x: u64, stop: u64) -> u64 {
    v2_abort();
    let ep = v3t_stamp_new();
    let c = x;
    let n = 0;
    while c < D3_OV && c != stop && n < D3_OV fuel D3_OV {
        let v = v3t_ov_alist(c);
        let k = 0;
        while v != 0 && k < V3T_AVMAX fuel V3T_AVMAX {
            let e = v3t_av_ent(v);
            if v3t_stamp(v3t_own(D3Site.Stamp), 1, e, ep) == 1 {
                d3_stage_a(e, ep);
            }
            v = v3t_av_next(v);
            k = k + 1;
        }
        c = v3t_par(c);
        n = n + 1;
    }
    c = x;
    n = 0;
    while c < D3_OV && c != stop && n < D3_OV fuel D3_OV {
        let u = v3t_ov_slist(c);
        let k2 = 0;
        while u != 0 && k2 < V3T_SVMAX fuel V3T_SVMAX {
            let s = v3t_sv_ent(u);
            if v3t_stamp(v3t_own(D3Site.Stamp), 2, s, ep) == 1 {
                d3_stage_s(s);
            }
            u = v3t_sv_next(u);
            k2 = k2 + 1;
        }
        c = v3t_par(c);
        n = n + 1;
    }
    return 0;
}

// 1 when slot x or a slot below it on the path wrote something.
fn d3_path_writes(x: u64) -> u64 {
    let c = x;
    let n = 0;
    while c < D3_OV && n < D3_OV fuel D3_OV {
        if v3t_ov_count(c) != 0 {
            return 1;
        }
        c = v3t_par(c);
        n = n + 1;
    }
    return 0;
}

// The W2 seam (docs/engine/disk3.md): the root of the state at the current
// position, every pending block on the path closed over the committed
// store. Today the path's writes are staged into v2 and rooted
// (v2_root_pending); a streaming root engine replaces this function and
// nothing else.
@span(out32, 32) fn d3_close(out32: u64) -> u64 {
    d3_stg = 0;
    // a block the pipeline deferred on this path: its root first
    // (node/state_disk3_pipe.tl)
    if d3p_on_path() == 1 {
        d3p_settle(1);
    }
    let x = d3_top();
    if x == V3T_NONE || d3_path_writes(x) == 0 {
        if d3x_on != 1 {
            v2_abort();
        }
        return d3_head_root(out32);
    }
    // a sealed tip with no block open on it (or an open one that wrote
    // nothing): its kept root
    let t = v3t_tip_slot();
    if t < D3_OV && d3_oroot_ok[t] == 1 && (v3t_open_slot() == V3T_NONE || v3t_ov_count(v3t_open_slot()) == 0) {
        d3_n_cached = wadd(d3_n_cached, 1);
        return v3t_cp32(out32, 32, 0, d3_orootp(t), 32, 0);
    }
    // r3 on (TL_D3_R3=1): its streamed tries close (node/state_disk3_r3.tl)
    if d3s_up == 1 {
        if d3_pre_ok(x) == 1 {
            d3s_take_pre(wsub(d3_pre_bn, 1), out32);
            d3_n_pre = wadd(d3_n_pre, 1);
        } else {
            if d3_pre_bn != 0 {
                d3_n_prex = wadd(d3_n_prex, 1);
            }
            d3s_root(out32);
        }
        d3_pre_bn = 0;
        d3_n_roots = wadd(d3_n_roots, 1);
        return 0;
    }
    // over the kept layers on the path (the others are another fork's)
    let j = d3_kprefix();
    d3_kpop_to(j);
    let stop = V3T_NONE;
    if j > 0 && j <= 64 {
        stop = d3_kept[j - 1];
    }
    d3_stage_path(x, stop);
    d3_rc(v2_root_pending(out32), 4);
    d3_n_roots = wadd(d3_n_roots, 1);
    let o = v3t_open_slot();
    if o == x && o < D3_OV && v3t_par(o) == stop {
        d3_stg = 1;
    }
    return 0;
}

// The root's close started early (node/import.tl calls it before it hashes
// the receipts trie, so r3's workers root the state meanwhile): with r3 on,
// the close d3_close would make, made now and remembered; state_root takes
// that close's root when nothing moved or was written since (else it closes
// again, the early close's root left unread). TL_D3_PRE=0: nothing early.
var d3_pre_bn: R3Close;                // the early close's number + 1 (0: none)
var d3_pre_top: u64;
var d3_pre_wv: u64;                // d3_wv then
var d3_pre_rs: u64;                // r3's restarts then
var d3_wv: u64;                    // writes (d3_wrote) and r3 stream moves (d3s_own)
var d3_pre_on: u64;                // 1 + TL_D3_PRE (0: not read yet)
var d3_k_pre: [u8; 16] = "TL_D3_PRE=";
var d3_n_pre: u64;                 // early closes taken
var d3_n_prex: u64;                // early closes not taken

fn state_root_pre() -> u64 {
    d3_pre_bn = 0;
    if d3_rd() == 1 {
        return 0;
    }
    d3_init();
    if d3_pre_on == 0 {
        d3_pre_on = wadd(d3_env_num(bufaddr(d3_k_pre), 10, 1, 0), 1);
    }
    if d3_pre_on != 2 || d3s_up != 1 || d3_root_ok == 1 {
        return 0;
    }
    // d3_close's way to its r3 close, without the close yet
    if d3p_on_path() == 1 {
        d3p_settle(1);
    }
    let x = d3_top();
    if x == V3T_NONE || d3_path_writes(x) == 0 {
        return 0;
    }
    let t = v3t_tip_slot();
    if t < D3_OV && d3_oroot_ok[t] == 1 && (v3t_open_slot() == V3T_NONE || v3t_ov_count(v3t_open_slot()) == 0) {
        return 0;
    }
    let bn = d3s_post();
    d3_pre_bn = wadd(bn, 1);
    d3_pre_top = x;
    d3_pre_wv = d3_wv;
    d3_pre_rs = d3s_stat(6);
    return 0;
}

// The early close is this position's, unmoved and unwritten since.
fn d3_pre_ok(x: u64) -> u64 {
    if d3_pre_bn == 0 || d3s_up != 1 {
        return 0;
    }
    if d3_pre_bn != d3s_bn || d3_pre_top != x || d3_pre_wv != d3_wv || d3_pre_rs != d3s_stat(6) {
        return 0;
    }
    return 1;
}

@refines(rs_root, rk_check_all) @span(out32, 32) fn state_root(out32: u64) -> u64 {
    // TL_D3_SHADOW: the timed block's end (a shadow child exits here)
    d3sh_end();
    if d3_rd() == 1 {
        // the split mempool process roots nothing
        v3t_z32(out32, 32, 0);
        return IfRes.Unavailable;
    }
    d3_init();
    if d3_root_ok == 0 {
        d3_close(bufaddr(d3_root));
        d3_root_ok = 1;
    }
    return v3t_cp32(out32, 32, 0, bufaddr(d3_root), 32, 0);
}

// --- blocks -----------------------------------------------------------------------

// The state-bloat alias (node/state_full.tl sf_parent_root): block 1's
// parent root is block 0's header root (the alloc alone), its state the
// store's.
@span(parent_root32, 32) fn d3_parent_root(number: BlockNum, parent_root32: StateRoot) -> u64 {
    if number == 1 && d3_al_sealed == 1 && v3t_eq32(parent_root32, 32, 0, bufaddr(d3_al_from), 32, 0) == 1 {
        return bufaddr(d3_al_to);
    }
    return parent_root32;
}

// The current root against want32: 1 when equal.
@span(want32, 32) fn d3_root_is(want32: u64) -> u64 {
    let r = mpt_sl(bufaddr(d3_tmp), 512, 128, 32);
    state_root(r);
    return v3t_eq32(r, 32, 0, want32, 32, 0);
}

@refines(rs_begin, rk_check_all) fn bk_state_begin_block(number: BlockNum, parent_root32_in: StateRoot) -> u64 {
    // no write-back hint crosses a block boundary (d3_slot_hinted)
    if_shint = 0;
    let r = d3_begin(number, parent_root32_in);
    if r == IfRes.Ok {
        // TL_D3_SHADOW: a forked child runs the block first (the child
        // returns here, a reader with its block open)
        d3sh_begin(number);
        // the block's transactions' keys read ahead when node/import.tl
        // runs one (node/state_disk3_pftx.tl's d3pf_block; TL_V3_PF)
        d3pf_block();
    }
    return r;
}

fn d3_begin(number: BlockNum, parent_root32_in: StateRoot) -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_begin_block(number);
    }
    d3_owner();
    sf_exec_full();
    d3_gen_seal();
    if d3_store == 0 {
        return d3_die(89);
    }
    // the view moved on after an adoption the stager made since the last
    // block's idle (it lands after the idle: the stager finalizes what the
    // commit published), before the block's reads (node/state_disk3_stx.tl)
    d3x_pre();
    // the veto again (sb_store_load): the follower's front
    // (node/rpc_trace_state.tl state_begin_block) clears it before each block
    if_par_veto = 1;
    if d3_inblk == 0 {
        if parent_root32_in != 0 {
            let p = d3_parent_root(number, d3_raw(parent_root32_in, 32));
            if d3_root_is(p) == 0 {
                return IfRes.Invalid;
            }
        }
        if v3t_begin() == V3T_NONE {
            return IfRes.Invalid;
        }
        d3_inblk = 1;
        d3_number = number;
        d3_first = number;
        return IfRes.Ok;
    }
    if parent_root32_in != 0 {
        let p2 = d3_parent_root(number, d3_raw(parent_root32_in, 32));
        if d3_root_is(p2) == 0 {
            return IfRes.Invalid;
        }
    }
    d3_number = number;
    return IfRes.Ok;
}

// The root as the position stands after a move: the tip's kept root, or
// the committed one.
fn d3_root_at_tip() -> u64 {
    let t = v3t_tip_slot();
    if t == V3T_NONE {
        d3_head_root(bufaddr(d3_root));
        d3_root_ok = 1;
        return 0;
    }
    if t < D3_OV && d3_oroot_ok[t] == 1 {
        v3t_cp32(bufaddr(d3_root), 32, 0, d3_orootp(t), 32, 0);
        d3_root_ok = 1;
        return 0;
    }
    d3_root_ok = 0;
    return 0;
}

@refines(rs_abort, rk_check_all) fn bk_state_abort() -> u64 {
    d3_init();
    if d3_rd() == 1 {
        return d3r_abort();
    }
    if d3_inblk == 1 {
        d3s_abort();
        d3_inblk = 0;
        if d3x_on != 1 {
            v2_abort();
        }
        d3_root_at_tip();
        d3p_gone();
    }
    return IfRes.Ok;
}

// The open block sealed as a slot: its root kept when it is the root of
// the state as it stands. The slot, or V3T_NONE.
fn d3_seal_open() -> u64 {
    let ok = d3_root_ok;
    let x = v3t_seal();
    if x >= D3_OV {
        return V3T_NONE;
    }
    d3_inblk = 0;
    d3_oroot_ok[x] = ok;
    if ok == 1 {
        v3t_cp32(d3_orootp(x), 32, 0, bufaddr(d3_root), 32, 0);
    }
    d3_onum[x] = d3_number;
    d3_ofirst[x] = d3_first;
    if ok == 1 {
        d3_keep(x);
    }
    d3_stg = 0;
    return x;
}

// Sealed slot x's rooted batch kept as v2's next unfinalized layer when
// every slot below it is kept, its root is the one staged, and it destroys
// nothing (v2 keeps no wipe): its finalization then roots nothing.
fn d3_keep(x: u64) -> u64 {
    // r3 roots: the slot staged and kept with r3's root (node/state_disk3_r3.tl)
    if d3s_up == 1 {
        return d3s_keep(x);
    }
    if x >= D3_OV || d3_nk >= 64 || v3t_ov_wipes(x) != 0 {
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
    if v3t_ov_count(x) == 0 {
        // a block that wrote nothing keeps an empty layer, so the chain
        // goes on
        v2_abort();
        d3_rc(v2_root_pending(mpt_sl(bufaddr(d3_tmp), 512, 160, 32)), 4);
    } else if d3_stg == 0 {
        return 0;
    }
    // the batch's keys refused in admission's prefetches from views
    // older than this layer (store/v3_pf.tl's write horizon)
    v3p_note_staged();
    if v2_keep_root(d3_onum[x]) != 0 {
        v2_abort();
        return 0;
    }
    let k = d3_nk;
    if k >= 64 {
        return 0;
    }
    d3_kept[k] = x;
    d3_nk = k + 1;
    d3_n_keeps = wadd(d3_n_keeps, 1);
    return 0;
}

// Sealed slot x (a child of the committed head, on the path) finalized
// into the store as block number and collapsed.
fn d3_commit1(x: u64) -> u64 {
    if x >= D3_OV {
        return d3_die(95);
    }
    // a forked build child armed on a path x is not on: killed first
    // (node/state_disk3_kid.tl); so are verifier workers of a hand whose
    // path x is not on, and the hand is marked (node/state_disk3_par.tl)
    d3c_commit(x);
    d3w_commit(x);
    v3t_position(x);
    // the block the pipeline deferred: its root first, and kept with it
    // when it can be (node/state_disk3_pipe.tl)
    if d3p_blk != 0 && d3p_x == x {
        d3p_take(1);
    }
    // a destroy changes slots of its account the table never read: the
    // stager's store at the head before any read after it
    let wipes = v3t_ov_wipes(x);
    if d3_nk > 0 && d3_kept[0] == x {
        // its rooted batch is the bottom kept layer: final without a root
        v3t_store_ahead(v3t_own(D3Site.Store));
        if d3x_on == 1 {
            // its entry, built at the keep, to the stager
            // (node/state_disk3_stx.tl)
            d3x_publish(d3x_kq[x], wadd(v3t_epoch, 1), d3_orootp(x));
            d3x_n_kpub = wadd(d3x_n_kpub, 1);
        } else {
            // r3's bucket records of it (node/state_disk3_r3.tl)
            d3s_bk_kept(x);
            d3_rc(v2_finalize_kept(d3_onum[x]), 6);
        }
        let nk = d3_nk;
        let i = 1;
        while i < nk && i < 64 fuel 64 {
            d3_kept[i - 1] = d3_kept[i];
            i = i + 1;
        }
        if nk > 0 {
            d3_nk = nk - 1;
        }
        d3_n_kfin = wadd(d3_n_kfin, 1);
    } else {
        // the kept layers are another fork's: gone
        d3_kpop_to(0);
        if d3s_up == 1 {
            // r3's root and storage roots (node/state_disk3_r3.tl)
            d3s_fin(x);
        } else {
            d3_stage_path(x, V3T_NONE);
            v3t_store_ahead(v3t_own(D3Site.Store));
            v3p_note_staged();
            d3_rc(v2_finalize(d3_onum[x]), 6);
        }
    }
    if wipes != 0 {
        d3x_sync();
    }
    // the codes its accounts name are the store's now
    let v = v3t_ov_alist(x);
    let k = 0;
    let b = bufaddr(d3_ab2);
    while v != 0 && k < V3T_AVMAX fuel V3T_AVMAX {
        let e = v3t_av_ent(v);
        v3t_aget(e, b);
        let c = d3_cfind(mpt_sl(b, 112, 48, 32));
        if c != 0 {
            let ce = d3_ce(c);
            v3t_w(ce, D3_CE, 48, v3t_r(ce, D3_CE, 48) | 1);
        }
        v = v3t_av_next(v);
        k = k + 1;
    }
    d3h_commit(x);
    if d3s_commit1(x) != 0 {
        return d3_die(95);
    }
    // the deferred block final (its root kept for pp_st_attach), or
    // dropped with another fork
    d3p_committed(x);
    d3_n_commits = wadd(d3_n_commits, 1);
    return 0;
}

// Every slot on the path from the committed head to x, oldest first,
// committed. 0, or 1 when x is not sealed.
fn d3_commit_to(x: u64) -> u64 {
    let t0 = r3s_now();
    let rc = d3_commit_to0(x);
    d3_lt(6, t0);
    return rc;
}

fn d3_commit_to0(x: u64) -> u64 {
    if x >= D3_OV || v3t_state(x) != 2 {
        return 1;
    }
    let it = 0;
    while it < D3_OV fuel D3_OV {
        // the oldest slot of the path: the one whose parent is the head
        let c = x;
        let n = 0;
        while c < D3_OV && v3t_par(c) != V3T_NONE && n < D3_OV fuel D3_OV {
            c = v3t_par(c);
            n = n + 1;
        }
        d3_commit1(c);
        if c == x {
            break;
        }
        it = it + 1;
    }
    v3t_position(V3T_NONE);
    d3_root_at_tip();
    d3_idle();
    return 0;
}

// Between blocks: the slabs' and the stager ring's pages ahead of their
// allocation present, the record table back to its budget, then the nonce feeder's window inserted
// (node/state_disk3_hot.tl d3hf_step: after the eviction, so it stays).
// It maps and allocates nothing (tl0c/mem.tl, tlc mem0): the record table
// is held to its budget by evicting, never by growing (bugrev/d3_evict_grow).
@mem_budget(0) fn d3_idle() -> u64 {
    // the stager's view moved on (node/state_disk3_stx.tl): what the table
    // may evict
    d3x_tick();
    v3t_ahead();
    d3_evict_idle();
    d3hf_step();
    d3s_warm_poll();
    // a forked child's reads folded in while it runs (node/state_disk3_kid.tl:
    // nothing without one, or once a commit left its path)
    d3c_fold(4096);
    d3_memline();
    return 0;
}

fn d3_evict_idle() -> u64 {
    if v3t_stat(0) <= v3t_budget(1) && v3t_stat(1) <= v3t_budget(2) {
        return 0;
    }
    if d3_evk > 1 {
        // tests: several blocks' commits between two syncs of the nonce
        // tables (a ring that comes round between them)
        d3_evn = wadd(d3_evn, 1);
        if d3_evn % d3_evk != 0 {
            return 0;
        }
    }
    // the nonce ring's tables take what commits wrote first: an evicted
    // entry's committed value leaves the table
    d3h_sync();
    let o = v3t_own(D3Site.Evict);
    let n = v3t_evict_idle(o, v3t_budget(1), v3t_budget(2));
    if d3x_on == 1 && (v3t_stat(0) > v3t_budget(1) || v3t_stat(1) > v3t_budget(2)) && d3x_v < v3t_epoch {
        // what the stager's view held back: the view moved on, again
        d3x_advance();
        n = wadd(n, v3t_evict_idle(o, v3t_budget(1), v3t_budget(2)));
    }
    d3h_after_evict();
    if n > 0 {
        d3_n_evict = wadd(d3_n_evict, 1);
        if d3_mib < 64 {
            d3_say(bufaddr(d3_m_ev), 32);
            put_num(n);
            put(10);
        }
    }
    return 0;
}

@refines(rs_commit, rk_check_all) fn bk_state_commit() -> u64 {
    d3_init();
    d3_owner();
    if d3_inblk == 0 {
        return IfRes.Ok;
    }
    let x = d3_seal_open();
    if x == V3T_NONE {
        return IfRes.Invalid;
    }
    d3_ovopen = 0;
    d3_commit_to(x);
    return IfRes.Ok;
}

// --- overlays (node/state_full.tl's header, node/iface.tl) -------------------------

@span(d32, 32) fn ovl_head(d32: u64) -> u64 {
    d3_init();
    return v3t_cp32(bufaddr(d3_head), 32, 0, d32, 32, 0);
}

// The slot of digest d32 (0 or the head's: V3T_NONE), or D3_NONE - 1 when
// unknown.
fn d3_slot_of(d32: u64) -> u64 {
    if d32 == 0 {
        return V3T_NONE;
    }
    let p = d3_raw(d32, 32);
    if v3t_eq32(p, 32, 0, bufaddr(d3_head), 32, 0) == 1 {
        return V3T_NONE;
    }
    let x = d3_find(p);
    if x == D3_NONE {
        return D3_NONE - 1;
    }
    return x;
}

@refines(rs_ovl_open, rk_check_all) fn ovl_open(d32: u64) -> u64 {
    d3_init();
    d3_owner();
    d3_gen_seal();
    if d3_inblk == 1 {
        bk_state_abort();
    }
    d3_ovopen = 0;
    let x = d3_slot_of(d32);
    if x == D3_NONE - 1 {
        return IfRes.Invalid;
    }
    v3t_position(x);
    d3_root_at_tip();
    d3_ovopen = 1;
    return IfRes.Ok;
}

@refines(rs_ovl_seal, rk_check_all) @span(d32, 32) fn ovl_seal(d32: u64) -> u64 {
    // TL_D3_SHADOW: the timed block's end (node/state_disk3_sh.tl)
    d3sh_end();
    d3_init();
    if d3c_kid == 1 || d3w_v[7] == 1 {
        // the forked build child or a verifier worker: its block keeps the
        // digest (node/state_disk3_kid.tl)
        return d3c_seal(d32);
    }
    if d3_ovopen == 0 || d3_inblk == 0 || d3_find(d32) != D3_NONE {
        return IfRes.Invalid;
    }
    let x = d3_seal_open();
    if x == V3T_NONE {
        return IfRes.Invalid;
    }
    v3t_cp32(d3_digp(x), 32, 0, d32, 32, 0);
    d3_ovopen = 0;
    return IfRes.Ok;
}

@refines(rs_ovl_drop, rk_check_all) fn ovl_drop(d32: u64) -> u64 {
    d3_init();
    if d32 == 0 {
        if d3_inblk == 1 {
            bk_state_abort();
        }
        d3_ovopen = 0;
        return IfRes.Ok;
    }
    let x = d3_find(d3_raw(d32, 32));
    if x == D3_NONE || d3_inblk == 1 {
        return IfRes.Invalid;
    }
    let i = 0;
    while i < d3_nk && i < 64 fuel 64 {
        if d3_kept[i] == x {
            d3_kpop_to(i);
            break;
        }
        i = i + 1;
    }
    let t = v3t_tip_slot();
    d3s_drop(x);
    d3p_gone();
    if v3t_tip_slot() != t {
        d3_root_at_tip();
    }
    return IfRes.Ok;
}

@refines(rs_ovl_commit, rk_check_all) fn ovl_commit(d32: u64) -> u64 {
    d3_init();
    d3_owner();
    let x = d3_find(d3_raw(d32, 32));
    if x == D3_NONE || d3_inblk == 1 {
        return IfRes.Invalid;
    }
    d3_ovopen = 0;
    let t0 = r3s_now();
    d3_commit_to(x);
    d3p_commitns = wadd(d3p_commitns, wsub(r3s_now(), t0));
    v3t_cp32(bufaddr(d3_head), 32, 0, d3_raw(d32, 32), 32, 0);
    return IfRes.Ok;
}

@refines(rs_ovl_home, rk_check_all) fn ovl_home() -> u64 {
    d3_init();
    d3_gen_seal();
    if d3_inblk == 1 {
        bk_state_abort();
    }
    d3_ovopen = 0;
    v3t_position(V3T_NONE);
    d3_root_at_tip();
    return IfRes.Ok;
}

// No lazy head here (node/state_full.tl's ovl_home_lazy): home at once,
// and nothing for node/state_api.tl's readers to settle.
var bk_home_due: u64;
fn ovl_home_lazy() -> u64 { return ovl_home(); }
@total fn ovl_settle() -> u64 { return IfRes.Ok; }
@total @span(addr20, 20) fn bk_state_home_a(addr20: u64, whole: u64) -> u64 { return 0; }
@total @span(addr20, 20, slot32, 32) fn bk_state_home_s(addr20: u64, slot32: u64) -> u64 { return 0; }

@total fn ovl_on() -> u64 { return 1; }
@total fn ovl_max() -> u64 { return D3_OV; }

fn ovl_has(d32: u64) -> u64 {
    d3_init();
    if d3_find(d3_raw(d32, 32)) == D3_NONE {
        return 0;
    }
    return 1;
}

fn ovl_nth(i: u64) -> u64 {
    if i >= D3_OV || v3t_state(i) != 2 {
        return 0;
    }
    return d3_digp(i);
}

// --- genesis and the store ----------------------------------------------------------

@span(return, D3_GAE) fn d3_gap(i: u64) -> u64 {
    if d3_ga == 0 || i >= D3_GA {
        exit(95);
    }
    return mpt_sl(d3_ga, D3_GAB, i * D3_GAE, D3_GAE);
}

@span(return, D3_GSE) fn d3_gsp(i: u64) -> u64 {
    if d3_gs == 0 || i >= D3_GS {
        exit(95);
    }
    return mpt_sl(d3_gs, D3_GSB, i * D3_GSE, D3_GSE);
}

fn prestate_reset() -> u64 {
    d3_init();
    if d3_inblk == 1 && d3_ovopen == 0 {
        bk_state_abort();
    }
    d3_gen_seal();
    return 0;
}

// The genesis load sealed (the first block, positioning or reset after the
// genesis lines): the bloated root kept for the alias; without a store a
// disk3 node cannot go on.
fn d3_gen_seal() -> u64 {
    if d3_gen == 0 || d3_gan == 0 {
        return 0;
    }
    d3_gen = 0;
    if d3_store == 0 {
        return d3_die(89);
    }
    if d3_al_on == 1 && d3_al_sealed == 0 {
        d3_head_root(bufaddr(d3_al_to));
        d3_al_sealed = 1;
    }
    d3_root_at_tip();
    return 0;
}

@span(addr20, 20, bal32, 32, code, code_len) fn prestate_account(addr20: u64, bal32: u64, nonce: Nonce, code: u64, code_len: Len) -> u64 {
    d3_init();
    if d3_gen == 0 {
        return 0;
    }
    if d3_gan == D3_GA {
        return d3_die(95);
    }
    let g = d3_gap(d3_gan);
    d3_gan = d3_gan + 1;
    v3t_aset(g, D3_GAE, 0, addr20);
    v3t_w(g, D3_GAE, 24, nonce);
    v3t_cp32(g, D3_GAE, 32, bal32, 32, 0);
    st_keccak256(code, code_len, mpt_sl(g, D3_GAE, 64, 32));
    return 0;
}

@span(addr20, 20, key32, 32, val32, 32) fn prestate_slot(addr20: u64, key32: u64, val32: u64) -> u64 {
    d3_init();
    if d3_gen == 0 {
        return 0;
    }
    if d3_gsn == D3_GS || d3_gan == D3_GA {
        return d3_die(95);
    }
    // a slot of an account no A line named makes it (state_full's)
    let found = 0;
    let i = 0;
    while i < d3_gan && i < D3_GA fuel D3_GA {
        if v3t_aeq(d3_gap(i), D3_GAE, 0, addr20) == 1 {
            found = 1;
            break;
        }
        i = i + 1;
    }
    if found == 0 {
        let g = d3_gap(d3_gan);
        d3_gan = d3_gan + 1;
        pf_zero(g, D3_GAE);
        v3t_aset(g, D3_GAE, 0, addr20);
        v3t_cp32(g, D3_GAE, 64, bufaddr(d3_kempty), 32, 0);
    }
    let s = d3_gsp(d3_gsn);
    d3_gsn = d3_gsn + 1;
    v3t_aset(s, D3_GSE, 0, addr20);
    v3t_cp32(s, D3_GSE, 32, key32, 32, 0);
    v3t_cp32(s, D3_GSE, 64, val32, 32, 0);
    return 0;
}

@total fn witness_node(p: u64, n: u64) -> u64 {
    return 0;
}

// The alloc's root from the genesis lines (store/state_root.tl from
// scratch): the root block 0's header carries.
@span(out32, 32) fn d3_gen_root(out32: u64) -> u64 {
    sr_begin();
    let i = 0;
    let z = mpt_sl(bufaddr(d3_tmp), 512, 256, 32);
    v3t_z32(z, 32, 0);
    while i < d3_gan && i < D3_GA fuel D3_GA {
        let g = d3_gap(i);
        // the last line of an address wins: list it once, at its last
        let later = 0;
        let j = i + 1;
        while j < d3_gan && j < D3_GA fuel D3_GA {
            if v3t_aeq(d3_gap(j), D3_GAE, 0, mpt_sl(g, D3_GAE, 0, 20)) == 1 {
                later = 1;
                break;
            }
            j = j + 1;
        }
        if later == 0 {
            sr_account(mpt_sl(g, D3_GAE, 0, 20), v3t_r(g, D3_GAE, 24), mpt_sl(g, D3_GAE, 32, 32), mpt_sl(g, D3_GAE, 64, 32));
            sr_account_ext(z);
            let k = 0;
            while k < d3_gsn && k < D3_GS fuel D3_GS {
                let s = d3_gsp(k);
                if v3t_aeq(s, D3_GSE, 0, mpt_sl(g, D3_GAE, 0, 20)) == 1 {
                    sr_slot(mpt_sl(s, D3_GSE, 32, 32), mpt_sl(s, D3_GSE, 64, 32));
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
    return sr_root(out32);
}

// prestate_load_file's first step (node/state_full.tl): 0, or 1 when the
// genesis load is sealed already. Keeps the alloc's root.
fn prestate_bloat_begin() -> u64 {
    d3_init();
    if d3_gen == 0 {
        return 1;
    }
    if d3_al_on == 0 {
        d3_gen_root(bufaddr(d3_al_from));
        d3_al_on = 1;
    }
    return 0;
}

// The state root block 0's header carries.
@span(out32, 32) fn state_genesis_root(out32: u64) -> u64 {
    d3_init();
    if d3_al_on == 1 {
        return v3t_cp32(out32, 32, 0, bufaddr(d3_al_from), 32, 0);
    }
    if d3_store == 0 {
        return d3_gen_root(out32);
    }
    return state_root(out32);
}

@total fn sf_bl_root() -> u64 {
    if d3_al_sealed == 0 {
        return 0;
    }
    return bufaddr(d3_al_to);
}

var d3_path: [u8; 4096];

// v2w_open of the NUL-terminated path (within 4096 bytes): 0, or its code.
fn d3_open(path: u64) -> u64 {
    let i = 0;
    while i < 4095 fuel 4095 {
        let c = load8(d3_raw(wadd(path, i), 1));
        d3_path[i] = c;
        if c == 0 {
            return v2w_open(bufaddr(d3_path));
        }
        i = i + 1;
    }
    return 7;
}

const D3_SB_E_STORE = 13;

// The node input's F line of a v2 store: the store is the state. 0, or
// 13 when it does not open.
fn sb_store_load(path: u64) -> u64 {
    d3_init();
    d3h_init();
    d3h_check = d3_env_num(bufaddr(d3_hck), 13, 0, 0);
    // the test builds' canaries (tests/d3_canary.tl d3t_h_*)
    d3t_h_env();
    // the nonce feeder (node/state_disk3_hot.tl d3hf_*; TL_D3H_FEED=0: off)
    d3hf_on = d3_env_num(bufaddr(d3_fdk), 12, 1, 0);
    // the pre-T11 ring's capacity (node/state_disk3_hot.tl D3H_CAP0); the
    // test builds make it, r3's kept records ring and the eviction cadence
    // small (tests/d3_canary.tl d3t_sizes; a no-op in a node)
    d3h_cap0 = D3H_CAP0;
    d3t_sizes();
    if d3h_cap0 == 0 || d3h_cap0 > D3H_CAP0 {
        d3h_cap0 = D3H_CAP0;
    }
    d3hf_keep = d3_env_num(bufaddr(d3_fkk), 13, 0, 0);
    v3t_cnofuse = 0;
    if d3_env_num(bufaddr(d3_cfk), 12, 1, 0) == 0 {
        v3t_cnofuse = 1;
    }
    // a fresh WAL pre-written (store/v2_wal.tl v2w_prewrite; the front sets
    // TL_V2_PREWRITE=1 for v2 bundles)
    v2w_prewrite = d3_env_num(bufaddr(d3_pwk), 15, 0, 0);
    // tests: merge every k finalized blocks (0: v2's 32)
    v2w_config(d3_env_num(bufaddr(d3_mkk), 14, 0, 0), 0, 0);
    if d3_open(path) != 0 {
        return D3_SB_E_STORE;
    }
    d3_store = 1;
    d3_pid = d3_getpid();
    // TL_PAR's per-block workers and TL_PARX's run-ahead (node/import.tl
    // imp_px_start, imp_pa) fork with the block open and execute it in the
    // child, over this table's one writer: they halted at their first
    // write (93, node/state_disk3_r3.tl d3s_own) and the block stalled, and
    // before that check they wrote the parent's open slot and r3's rings.
    // Vetoed: every block runs in this process. So does the speculative
    // build (node/propose.tl pr_fork, the node input's "P 2"): its child
    // classified the pool through bk_state_* and halted (92) at every view.
    if_par_veto = 1;
    st_fetch = 1;
    // the split mempool process (TL_SPLITVAL=1, node/spv.tl) reads the
    // table and, through this reserved v2 slot, the store
    // (node/state_disk3_rd.tl); its pins hold what it is forked with
    st_fork_rd = 0;
    d3_rslot = 0;
    if d3_env_num(bufaddr(d3_spk), 12, 0, 0) == 1 {
        d3_rslot = v2e_reserve();
        if d3_rslot != 0 {
            st_fork_rd = 1;
            // set before the stager and the mempool process fork, so both
            // see it (TL_D3R_SXOWN, docs/engine/disk3.md "The shared index")
            d3_sxown = d3_env_num(bufaddr(d3_sxk), 13, 0, 0);
        }
    }
    // the cold-read prefetch's reads set up here, not in the block path
    // (node/state_disk3_pfb.tl; TL_V3_PF)
    d3pf_open();
    // "state file ok <entries>": the store's dump entries (datadir.tl meta)
    let m = mpt_sl(bufaddr(d3_tmp), 512, 0, 256);
    let n = v2_meta(m);
    if n >= 64 {
        let v = 0;
        let i = 0;
        while i < 8 fuel 8 {
            v = (v << 8) | load8(m + 56 + i);
            i = i + 1;
        }
        sf_bl_n = v;
    }
    d3s_start();
    // the pipelined node's deferrals (TL_PIPE=1, node/state_disk3_pipe.tl)
    d3p_open();
    d3_root_at_tip();
    // the expiring-nonce ring and seen set, read by a forked builder
    d3h_open();
    // TL_D3H_WAIT=1 (tests, benches): its tables adopted before the first
    // block, as a node running past the build's seconds has them
    if d3_env_num(bufaddr(d3_dwk), 12, 0, 0) == 1 {
        d3h_poll(1);
    }
    // the forked build child's reader slot (node/state_disk3_kid.tl),
    // reserved before the stager forks
    d3c_open();
    // TL_D3_SHADOW (node/state_disk3_sh.tl): its shared page
    d3sh_open();
    // TL_D3_STX=1: the stager owns the store from here on
    // (node/state_disk3_stx.tl)
    d3x_open();
    return 0;
}

fn sb_store_root(path: u64, dst: u64) -> u64 {
    d3_init();
    if d3_open(path) != 0 {
        return 0;
    }
    v2_root(d3_raw(dst, 32));
    v2w_drop();
    return 1;
}

@total fn sb_store_accounts() -> u64 { return v3t_stat(0); }
@total fn sb_store_slots() -> u64 { return v3t_stat(1); }
@total fn sb_store_ms_open() -> u64 { return 0; }
@total fn sb_store_ms_iter() -> u64 { return d3_n_commits; }

// the disk stores' restart anchor (node/val_glue.tl vg_store_replay):
// the store's last committed block.
fn sf_store_block() -> u64 {
    if d3_store == 0 {
        return 0;
    }
    if d3x_on == 1 {
        return d3x_head_block();
    }
    return v2_block();
}

// Counters: 0 roots staged, 1 roots kept, 2 commits, 3 account fills,
// 4 slot fills, 5 evictions, 6 batches kept, 7 finalized from them, 8
// kept layers popped, 10 and 11 account and slot fills read from the
// store (no side or hot answer), 12 the ns those reads took.
@total fn d3_stat(i: u64) -> u64 {
    if i == 0 {
        return d3_n_roots;
    }
    if i == 1 {
        return d3_n_cached;
    }
    if i == 2 {
        return d3_n_commits;
    }
    if i == 3 {
        return d3_n_fills_a;
    }
    if i == 4 {
        return d3_n_fills_s;
    }
    if i == 6 {
        return d3_n_keeps;
    }
    if i == 7 {
        return d3_n_kfin;
    }
    if i == 8 {
        return d3_n_kpops;
    }
    if i == 10 {
        return d3_n_store_a;
    }
    if i == 11 {
        return d3_n_store_s;
    }
    if i == 12 {
        return d3_ns_store;
    }
    return d3_n_evict;
}

// The state tables' far probes since the last take (store/state.tl's; this
// backend has none).
@total fn bk_state_far_take() -> u64 {
    return 0;
}

unitless d3_cbytes.len "a byte length, kept u64: callers pass D3_CODE_CAP and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
