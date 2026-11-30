// v2.tl: datadir v2's engine (docs/DISK_NODE.md 2-4, milestone M1), prefix
// v2_. The node (node/state_disk2.tl), the datadir tool (store/v2_eng.tl)
// and the tests call it; nothing else touches its pages.
//
// Layout (one file, state.v2): page 0 and 1 are the double superblock,
// every other page is 4 KiB of one kind (store/pages.tl): FA (accounts,
// sorted by keccak(addr)), FS (one owner's slots, sorted by keccak(slot),
// slot preimages inline when the datadir keeps them), CODE, TT (top-table
// summaries), IX (page index chunks, store/v2_index.tl) and META (the chain
// the superblock names: index directories, tries, codes, meta bytes).
//
// The trie: every trie (the account trie, one per owner with slots) has a
// bucket depth D. With D = 0 (a trie of at most 2 * v2_bk() leaves) the
// root is rebuilt from all its leaves. With D >= 1 the summaries of every
// prefix of at most D nibbles stay in RAM (levels 0..D, 16^k entries each);
// a summary is EMPTY, LEAF (one leaf: its key and value) or NODE (two or
// more leaves: the branch at depth lcp, its hash, and a key that names the
// nibbles above it). Level D's summaries (the buckets) are on TT pages;
// the levels above are rebuilt from them at open. No trie node below D is
// stored: a dirty bucket is rebuilt from its leaves, on the pages its
// writes read anyway. A root is: dirty buckets rebuilt, the summaries on
// their paths recomputed, storage roots into the account leaves, then the
// account trie the same way.
//
// API (return 0 = ok unless noted; error codes as store/eng.tl's):
//   v2_create(path, flags)   a fresh, empty datadir (flags 1: keep slot
//                            preimages), committed at block 0
//   v2_open(path) / v2_close()
//   reads of the committed state:
//     v2_account(addr, dst136)   1/0; eng_account's layout (nonce word,
//                                balance, code hash, storage root, cc)
//     v2_slot(addr, slot, out32) 1/0
//     v2_code(hash, dst, cap)    len + 1, or 0
//     v2_slots_iter(addr), v2_next(k, v)   raw slot (zero without
//                                preimages) and value, in hashed order
//     v2_accounts_iter(), v2_next_account(addr_out, dst136)
//     v2_root(out32), v2_block(), v2_meta(dst256)
//   a block's writes (staged in RAM until v2_commit or v2_abort):
//     v2_put_account(addr, nonce, bal, ch, cc), v2_del_account(addr) (the
//     account and every slot), v2_put_slot(addr, slot, val) (zero
//     deletes), v2_put_code(hash, p, len), v2_set_meta(p, n)
//   v2_root_pending(out32)     the state root with the staged writes
//   v2_commit(block)           the staged writes durable: changed pages
//                              rewritten copy-on-write, fsync, then the
//                              other superblock and fsync (M2 replaces this
//                              with a WAL record and a merger)
//   v2_abort()                 drop the staged writes
// Errors: 2 corrupt, 4 the newest commit damaged, 5 an import that did
// not finish, 6 locked/open, 7 no datadir, 8 slots for an account that does not exist after the batch,
// 9 a staging cap is full, 12 not open, 14 finalized blocks wait in delta
// layers (store/v2_wal.tl finalizes and merges them).
//
// Checked: every buffer is a span global of constant size (v2_setup, mapped
// NORESERVE: only touched pages cost memory), read through accessors that
// halt outside it. A page read is checked against the checksum its parent
// holds (index entry, TT list, meta chain, superblock); a mismatch is
// corruption: v2_bad is set and, with v2_failstop (the default), the
// process exits 94 rather than read a wrong state.

@deterministic;

const V2_HALT = 93;
const V2_CORRUPT = 94;
const V2_FMT = 2;
enum V2Kind {
    Empty,
    Leaf,
    Node,
}
const V2_SE = 80;                 // a summary in RAM
const V2_TE = 40;                 // a summary on a TT page
const V2_TPP = 101;               // summaries per TT page
const V2_LR = 192;                // a leaf: key 32 | vlen u64 | value RLP
const V2_VMAX = 152;
const V2_DMAX = 6;
const V2_LVB = 17179869184;       // level arrays of every trie (bump)
const V2_TCAP = 65536;            // tries with D >= 1 (plus the account trie)
const V2_TRE = 128;
const V2_TRB = 8388608;
const V2_TTCAP = 16777216;        // TT pages of every trie: 16 bytes each
const V2_TTB = 268435456;
const V2_VCAP = 4194304;          // LEAF summaries' values
const V2_VE = 160;
const V2_VSB = 671088640;
const V2_VFB = 16777216;
const V2_SACAP = 262144;          // staged accounts
const V2_SAE = 256;
const V2_SAB = 67108864;
const V2_SAMAP = 524288;
const V2_SSCAP = 4194304;         // staged slots
const V2_SSE = 128;
const V2_SSB = 536870912;
const V2_SSMAP = 8388608;
const V2_LRCAP = 4194304;         // leaves of one bucket / small trie / wiped owner
const V2_LRB = 805306368;
const V2_FLCAP = 67108864;        // free pages
const V2_FLB = 268435456;
const V2_PFCAP = 16777216;        // pages freed by the open commit
const V2_PFB = 67108864;
const V2_UCAP = 4194304;          // undo records: trie | index | old summary
const V2_UE = 112;
const V2_UB = 469762048;
const V2_MBB = 268435456;         // the meta stream
const V2_CCAP = 262144;           // codes
const V2_CE = 48;
const V2_CB = 12582912;
const V2_CPCAP = 4194304;         // code pages: pid | cs
const V2_CPB = 33554432;
const V2_CBUF = 16777216;         // staged code bytes
const V2_CSCAP = 65536;           // staged codes: hash | off | len
const V2_CSB = 3145728;
const V2_SOB = 33554432;          // sorted staged slot ids (u32), and a temp
const V2_PSET = 8388608;          // a page set (pids) for open's free map: bitmap bytes
const V2_NONE = 18446744073709551615;

var v2_ready: u64;
var v2_isopen: u64;
var v2_soft: u64;                 // 1: corruption is reported, not fatal (the DST)
// Canaries (tests/store/v2_dst.sh: each must be caught): 1 no fsync
// before the superblock, 2 a staged slot delete ignored by the bucket
// merge, 3 a lifted branch keeps no path nibble, 4 a wipe keeps the
// owner's old pages.
var v2_canary: u64;
var v2_bad: u64;
var v2_bucket: u64;               // leaves per bucket (0: 512)
var v2_flags: u64;                // 1: slot preimages
var v2_importing: u64;            // 1: a bulk import is in progress (superblock word at 112)
var v2_gen: u64;
var v2_blk: u64;
var v2_np: u64;                   // pages in the file
var v2_root_c: [u8; 32];          // the committed root
var v2_metab: [u8; 256];
var v2_metan: u64;
var v2_eroot: [u8; 32];           // keccak(0x80): the empty trie
var v2_kempty: [u8; 32];          // keccak of empty code

var v2_lv: u64;                   // V2_LVB
@range(17179869185) var v2_lvhw: u64;
var v2_tr: u64;                   // V2_TRB
@range(65537) var v2_ntr: u64;
var v2_tso: u64;                  // V2_TCAP u32: live tries sorted by owner
@range(65537) var v2_ntso: u64;
var v2_tt: u64;                   // V2_TTB
@range(16777217) var v2_tthw: u64;
var v2_vs: u64;                   // V2_VSB
var v2_vf: u64;                   // V2_VFB: free value slots (u32)
@range(4194305) var v2_vhw: u64;
@range(4194305) var v2_nvf: u64;
var v2_sa: u64;                   // V2_SAB
@range(262145) var v2_nsa: u64;
var v2_sam: u64;                  // V2_SAMAP u32 slots: staged account + 1
var v2_ss: u64;                   // V2_SSB
@range(4194305) var v2_nss: u64;
var v2_ssm: u64;                  // V2_SSMAP u32
var v2_ssd: u64;                  // V2_SSCAP bytes: 1 = dead (an earlier wipe)
var v2_so: u64;                   // V2_SOB
var v2_so2: u64;                  // V2_SOB
@range(4194305) var v2_nso: u64;
var v2_la: u64;                   // V2_LRB: stored leaves
var v2_lb: u64;                   // V2_LRB: merged
var v2_lc: u64;                   // V2_LRB: staged
var v2_fl: u64;                   // V2_FLB
@range(67108865) var v2_nfl: u64;
var v2_pf: u64;                   // V2_PFB
@range(16777217) var v2_npf: u64;
var v2_un: u64;                   // V2_UB
@range(4194305) var v2_nun: u64;
var v2_ua: u64;                   // V2_VFB: values allocated by the pending root
@range(4194305) var v2_nua: u64;
var v2_uf: u64;                   // V2_VFB: values a commit frees
@range(4194305) var v2_nuf: u64;
var v2_mb: u64;                   // V2_MBB
@range(268435457) var v2_mbn: u64;
var v2_cd: u64;                   // V2_CB
@range(262145) var v2_ncd: u64;
var v2_cp: u64;                   // V2_CPB
@range(4194305) var v2_cphw: u64;
var v2_cbuf: u64;                 // V2_CBUF
@range(16777217) var v2_cbn: u64;
var v2_cs: u64;                   // V2_CSB
@range(65537) var v2_ncs: u64;
var v2_pg: u64;                   // 65536: scratch pages (16)
var v2_dec: u64;                  // 1048576: a decoded page
var v2_pset: u64;                 // V2_PSET
var v2_itb: u64;                  // 1048576: the iterator's decoded page
var v2_dbk: u64;                  // 16 MiB: u32 dirty bucket ids
var v2_mr: u64;                   // V2_MRB: merged records of one page or owner
var v2_mpl: u64;                  // 4 MiB: the meta chain's page ids (u32)
var v2_pending: u64;              // 1: the staged writes' root is computed
var v2_pend_root: [u8; 32];
var v2_stage_ver: u64;            // bumps with every staged write
var v2_root_ver: u64;             // v2_stage_ver when the pending root was computed
var v2_tmp: [u8; 1024];
var v2_ref: [u8; 33];
var v2_key: [u8; 32];
var v2_key2: [u8; 32];
var v2_hk: [u8; 32];
var v2_val: [u8; 32];
var v2_rec: [u8; 256];
var v2_sum: [u8; 80];
var v2_pay: u64;                  // 66 levels x 600: branch payloads
var v2_nodeb: [u8; 640];
var v2_hpb: [u8; 48];
// iteration
var v2_it_on: u64;
var v2_it_pos: u64;
var v2_it_i: u64;
var v2_it_n: u64;
var v2_it_own: [u8; 32];
var v2_ai_on: u64;
var v2_ai_pos: u64;
var v2_ai_i: u64;
var v2_ai_n: u64;
// counters
var v2_reads: u64;
var v2_writes: u64;
// The WAL (store/v2_wal.tl) the superblock covers: the ring offset of the
// first record after its block, and that record's sequence number
var v2_wal_lw: u64;
var v2_wal_seq: u64;
var v2_wal_id: u64;                // the WAL's id: its records name it
var v2_it_hs: [u8; 32];           // the hslot v2_next_page returned last
var v2_ai_hk: [u8; 32];           // the haddr v2_next_account_page returned last
var v2_rehash: Len;

@halts("halt primitive: stops the process") fn v2_halt(code: u64) -> ! {
    exit(code);
    return 0;
}

@once fn v2_setup() -> u64 {
    if v2_ready == 1 {
        return 0;
    }
    v2x_init();
    v2_lv = mpt_block(V2_LVB, 1);
    v2_tr = mpt_block(V2_TRB, 1);
    v2_tso = mpt_block(262144, 1);
    v2_tt = mpt_block(V2_TTB, 1);
    v2_vs = mpt_block(V2_VSB, 1);
    v2_vf = mpt_block(V2_VFB, 1);
    v2_sa = mpt_block(V2_SAB, 1);
    v2_sam = mpt_block(2097152, 1);
    v2_ss = mpt_block(V2_SSB, 1);
    v2_ssm = mpt_block(33554432, 1);
    v2_ssd = mpt_block(V2_SSCAP, 1);
    v2_so = mpt_block(V2_SOB, 1);
    v2_so2 = mpt_block(V2_SOB, 1);
    // the staged sort's prefixes (v2_rsort)
    v2_rk0 = mpt_block(V2_RKB, 1);
    v2_rk1 = mpt_block(V2_RKB, 1);
    v2_la = mpt_block(V2_LRB, 1);
    v2_lb = mpt_block(V2_LRB, 1);
    v2_lc = mpt_block(V2_LRB, 1);
    v2_fl = mpt_block(V2_FLB, 1);
    v2_pf = mpt_block(V2_PFB, 1);
    v2_un = mpt_block(V2_UB, 1);
    v2_ua = mpt_block(V2_VFB, 1);
    v2_uf = mpt_block(V2_VFB, 1);
    v2_mb = mpt_block(V2_MBB, 1);
    v2_cd = mpt_block(V2_CB, 1);
    v2_cp = mpt_block(V2_CPB, 1);
    v2_cbuf = mpt_block(V2_CBUF, 1);
    v2_cs = mpt_block(V2_CSB, 1);
    v2_pg = mpt_block(65536, 1);
    v2_dec = mpt_block(1048576, 1);
    v2_pset = mpt_block(V2_PSET, 1);
    v2_pay = mpt_block(39600, 1);
    v2_itb = mpt_block(1048576, 1);
    v2q_db = mpt_block(524288, 1);
    v2_dbk = mpt_block(16777216, 1);
    v2_mr = mpt_block(V2_MRB, 1);
    v2_mpl = mpt_block(4194304, 1);
    pf_consts();
    st_keccak256(bufaddr(v2_tmp), 0, bufaddr(v2_kempty));
    v2_tmp[0] = 0x80;
    st_keccak256(bufaddr(v2_tmp), 1, bufaddr(v2_eroot));
    v2_tmp[0] = 0;
    v2_pc = mpt_block(V2_PCB, 1);
    v2_pct = mpt_block(V2_PCT, 1);
    v2_ready = 1;
    return 0;
}

// Leaves per bucket (tests make tries deep with a small one); before open.
@total fn v2_config(bucket: u64) -> u64 {
    if bucket >= 1 && bucket <= 65536 {
        v2_bucket = bucket;
    }
    return 0;
}

// 0: corruption sets v2_bad and reads answer absent (the crash DST).
@total fn v2_config_failstop(on: u64) -> u64 {
    v2_soft = 1 - (on & 1);
    return 0;
}

// Leaves per bucket.
@total fn v2_bk() -> u64 {
    if v2_bucket == 0 {
        return 512;
    }
    return v2_bucket;
}

// A checksum, kind or owner mismatch: never a wrong state.
@halts("unreviewed") fn v2_corrupt(code: u64) -> u64 {
    if v2_bad == 0 {
        v2_bad = code;
    }
    if v2_soft == 0 {
        exit(V2_CORRUPT);
    }
    return 0;
}

// --- accessors ------------------------------------------------------------------

@span(return, V2_TRE) fn v2_trp(t: u64) -> u64 {
    if v2_tr == 0 || t >= V2_TCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_tr, V2_TRB, t * V2_TRE, V2_TRE);
}

@span(return, 4096) fn v2_pgb(i: u64) -> u64 {
    if v2_pg == 0 || i >= 16 {
        exit(V2_HALT);
    }
    return mpt_sl(v2_pg, 65536, i * 4096, 4096);
}

@span(return, V2_SAE) fn v2_sap(i: u64) -> u64 {
    if v2_sa == 0 || i >= V2_SACAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_sa, V2_SAB, i * V2_SAE, V2_SAE);
}

@span(return, V2_SSE) fn v2_ssp(i: u64) -> u64 {
    if v2_ss == 0 || i >= V2_SSCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_ss, V2_SSB, i * V2_SSE, V2_SSE);
}

// Leaf record i of array a (0 stored, 1 merged, 2 staged).
@span(return, V2_LR) fn v2_lrp(a: u64, i: u64) -> u64 {
    if i >= V2_LRCAP || a > 2 {
        exit(V2_HALT);
    }
    if a == 0 {
        if v2_la == 0 {
            exit(V2_HALT);
        }
        return mpt_sl(v2_la, V2_LRB, i * V2_LR, V2_LR);
    }
    if a == 1 {
        if v2_lb == 0 {
            exit(V2_HALT);
        }
        return mpt_sl(v2_lb, V2_LRB, i * V2_LR, V2_LR);
    }
    if v2_lc == 0 {
        exit(V2_HALT);
    }
    return mpt_sl(v2_lc, V2_LRB, i * V2_LR, V2_LR);
}

@span(return, V2_VE) fn v2_vp(i: u64) -> u64 {
    if v2_vs == 0 || i >= V2_VCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_vs, V2_VSB, i * V2_VE, V2_VE);
}

@span(return, V2_UE) fn v2_up(i: u64) -> u64 {
    if v2_un == 0 || i >= V2_UCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_un, V2_UB, i * V2_UE, V2_UE);
}

@span(return, V2_CE) fn v2_cdp(i: u64) -> u64 {
    if v2_cd == 0 || i >= V2_CCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_cd, V2_CB, i * V2_CE, V2_CE);
}

@span(return, 48) fn v2_csp(i: u64) -> u64 {
    if v2_cs == 0 || i >= V2_CSCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_cs, V2_CSB, i * 48, 48);
}

@span(return, 600) fn v2_payp(lvl: u64) -> u64 {
    if v2_pay == 0 || lvl >= 66 {
        exit(V2_HALT);
    }
    return mpt_sl(v2_pay, 39600, lvl * 600, 600);
}

// u32 arrays: so (0), so2 (1), tso (2), vf (3), ua (4), uf (5), ssd bytes
fn v2_u32(a: u64, i: u64) -> u64 {
    if a == 0 {
        if v2_so == 0 || i >= 8388608 {
            exit(V2_HALT);
        }
        return pf_r32(v2_so, V2_SOB, 4 * i);
    }
    if a == 1 {
        if v2_so2 == 0 || i >= 8388608 {
            exit(V2_HALT);
        }
        return pf_r32(v2_so2, V2_SOB, 4 * i);
    }
    if a == 2 {
        if v2_tso == 0 || i >= 65536 {
            exit(V2_HALT);
        }
        return pf_r32(v2_tso, 262144, 4 * i);
    }
    if a == 3 {
        if v2_vf == 0 || i >= V2_VCAP {
            exit(V2_HALT);
        }
        return pf_r32(v2_vf, V2_VFB, 4 * i);
    }
    if a == 4 {
        if v2_ua == 0 || i >= V2_VCAP {
            exit(V2_HALT);
        }
        return pf_r32(v2_ua, V2_VFB, 4 * i);
    }
    if a == 5 {
        if v2_uf == 0 || i >= V2_VCAP {
            exit(V2_HALT);
        }
        return pf_r32(v2_uf, V2_VFB, 4 * i);
    }
    return v2_halt(V2_HALT);
}

fn v2_u32w(a: u64, i: u64, v: u64) -> u64 {
    let w = v & 0xFFFFFFFF;
    if a == 0 {
        if v2_so == 0 || i >= 8388608 {
            exit(V2_HALT);
        }
        return pf_w32(v2_so, V2_SOB, 4 * i, w);
    }
    if a == 1 {
        if v2_so2 == 0 || i >= 8388608 {
            exit(V2_HALT);
        }
        return pf_w32(v2_so2, V2_SOB, 4 * i, w);
    }
    if a == 2 {
        if v2_tso == 0 || i >= 65536 {
            exit(V2_HALT);
        }
        return pf_w32(v2_tso, 262144, 4 * i, w);
    }
    if a == 3 {
        if v2_vf == 0 || i >= V2_VCAP {
            exit(V2_HALT);
        }
        return pf_w32(v2_vf, V2_VFB, 4 * i, w);
    }
    if a == 4 {
        if v2_ua == 0 || i >= V2_VCAP {
            exit(V2_HALT);
        }
        return pf_w32(v2_ua, V2_VFB, 4 * i, w);
    }
    if a == 5 {
        if v2_uf == 0 || i >= V2_VCAP {
            exit(V2_HALT);
        }
        return pf_w32(v2_uf, V2_VFB, 4 * i, w);
    }
    return v2_halt(V2_HALT);
}

// u32 page id lists: free (0), pending free (1)
fn v2_pl(a: u64, i: u64) -> u64 {
    if a == 0 {
        if v2_fl == 0 || i >= V2_FLCAP {
            exit(V2_HALT);
        }
        return pf_r32(v2_fl, V2_FLB, 4 * i);
    }
    if v2_pf == 0 || i >= V2_PFCAP {
        exit(V2_HALT);
    }
    return pf_r32(v2_pf, V2_PFB, 4 * i);
}

fn v2_plw(a: u64, i: u64, v: u64) -> u64 {
    if a == 0 {
        if v2_fl == 0 || i >= V2_FLCAP {
            exit(V2_HALT);
        }
        return pf_w32(v2_fl, V2_FLB, 4 * i, v & 0xFFFFFFFF);
    }
    if v2_pf == 0 || i >= V2_PFCAP {
        exit(V2_HALT);
    }
    return pf_w32(v2_pf, V2_PFB, 4 * i, v & 0xFFFFFFFF);
}

@total @span(d, 32, s, 32) fn v2_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

@total @span(a, 32, b, 32) fn v2_eq32(a: u64, b: u64) -> u64 {
    if load64(a) == load64(b) && load64(a + 8) == load64(b + 8) && load64(a + 16) == load64(b + 16) && load64(a + 24) == load64(b + 24) {
        return 1;
    }
    return 0;
}

@total @span(p, 32) fn v2_z32(p: u64) -> u64 {
    if load64(p) == 0 && load64(p + 8) == 0 && load64(p + 16) == 0 && load64(p + 24) == 0 {
        return 1;
    }
    return 0;
}

@total @span(p, 32) fn v2_zero32(p: u64) -> u64 {
    store64(p, 0);
    store64(p + 8, 0);
    store64(p + 16, 0);
    store64(p + 24, 0);
    return 0;
}

// The first 8 bytes of p, big-endian.
@total @span(p, 8) fn v2_k8(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

@halts("unreviewed") fn v2_p16(k: u64) -> u64 {
    if k > 15 {
        return v2_halt(V2_HALT);
    }
    return 1 << (4 * k);
}

// The first entry of level k in a trie's level array: (16^k - 1) / 15.
@halts("unreviewed") fn v2_lbase(k: u64) -> u64 {
    if k > 15 {
        return v2_halt(V2_HALT);
    }
    return ((1 << (4 * k)) - 1) / 15;
}

// --- pages ----------------------------------------------------------------------

// Page pid into dst: 0, or 1 on a device error.
@span(dst, 4096) fn v2_pread(pid: u64, dst: u64) -> u64 {
    v2_reads = wadd(v2_reads, 1);
    if pid >= 4503599627370496 {
        return 1;
    }
    return v2d_read(pid * 4096, dst, 4096);
}

// The page cache (per process: forked root workers keep their own): the
// last V2_PCN verified pages, direct-mapped by page id, each tagged with
// its id and the checksum its parent named when it was read. A hit needs
// the same id and checksum, the check a read from the device makes, so a
// reused id whose parent names the new page misses. v2_reset empties it,
// so after an open (a crash, in the DSTs) every page is read again.
const V2_PCN = 8192;
const V2_PCB = 33554432;          // V2_PCN * 4096
const V2_PCT = 65536;             // V2_PCN * 8: tags, pid << 32 | cs (0: empty)
var v2_pc: u64;                   // V2_PCB
var v2_pct: u64;                  // V2_PCT
var v2_pc_hits: u64;

@span(return, 4096) fn v2_pcp(s: u64) -> u64 {
    if v2_pc == 0 || s >= V2_PCN {
        exit(V2_HALT);
    }
    return mpt_sl(v2_pc, V2_PCB, s * 4096, 4096);
}

fn v2_pc_tag(s: u64) -> u64 {
    if v2_pct == 0 || s >= V2_PCN {
        exit(V2_HALT);
    }
    return pf_r64(v2_pct, V2_PCT, s * 8);
}

fn v2_pc_set(s: u64, t: u64) -> u64 {
    if v2_pct == 0 || s >= V2_PCN {
        exit(V2_HALT);
    }
    return pf_w64(v2_pct, V2_PCT, s * 8, t);
}

fn v2_pc_clear() -> u64 {
    if v2_pct != 0 {
        pf_zero(v2_pct, V2_PCT);
    }
    return 0;
}

// Page pid, which its parent says has kind and checksum cs, into dst: 1,
// or 0 when it does not (v2_corrupt).
@span(dst, 4096) fn v2_pget(pid: u64, cs: u64, kind: PageKind, dst: u64) -> u64 {
    if pid < 2 || pid >= v2_np || pid > 4294967295 || cs > 4294967295 {
        v2_corrupt(2);
        return 0;
    }
    let s = pid & (V2_PCN - 1);
    let tag = (pid << 32) | cs;
    if v2_pc_tag(s) == tag {
        rlp_copy_from(dst, 4096, 0, v2_pcp(s), 4096, 0, 4096);
        if pf_r8(dst, 4096, 0) == kind {
            v2_pc_hits = wadd(v2_pc_hits, 1);
            return 1;
        }
    }
    if v2_pread(pid, dst) != 0 {
        v2_corrupt(2);
        return 0;
    }
    if pf_page_ok(dst, 4096, kind) == 0 || pf_r32(dst, 4096, 12) != cs {
        v2_corrupt(2);
        return 0;
    }
    rlp_copy_from(v2_pcp(s), 4096, 0, dst, 4096, 0, 4096);
    v2_pc_set(s, tag);
    return 1;
}

// A free page id (a page no durable superblock names), growing the file.
fn v2_palloc() -> u64 {
    if v2_nfl > 0 {
        v2_nfl = v2_nfl - 1;
        return v2_pl(0, v2_nfl);
    }
    let pid = v2_np;
    if pid >= 4294967295 {
        return v2_halt(V2_HALT + 1);
    }
    v2_np = pid + 1;
    if v2d_grow(v2_np * 4096) != 0 {
        flush();
        return v2_halt(78);
    }
    return pid;
}

// A page the open commit stops naming: free once its superblock is durable.
fn v2_pfree_later(pid: u64) -> u64 {
    if pid < 2 {
        return 0;
    }
    if v2_npf >= V2_PFCAP {
        return v2_halt(V2_HALT + 2);
    }
    v2_plw(1, v2_npf, pid);
    v2_npf = v2_npf + 1;
    return 0;
}

// Seal page pg (generation v2_gen + 1) and write it at a free page: its id
// (its checksum is pf_r32(pg, 4096, 12)).
@span(pg, 4096) fn v2_pnew(pg: u64) -> u64 {
    pf_seal(pg, 4096, wadd(v2_gen, 1));
    let pid = v2_palloc();
    v2_writes = wadd(v2_writes, 1);
    if v2d_write(pid * 4096, pg, 4096) != 0 {
        return v2_halt(78);
    }
    return pid;
}

// --- tries ----------------------------------------------------------------------
// record: 0 owner 32 | 32 D | 40 kind (0 storage, 1 accounts) | 48 level
// array offset (bytes in v2_lv) | 56 entries | 64 TT pages | 72 TT list
// offset (entries of 16 bytes in v2_tt) | 80 live

@total @span(r, V2_TRE) fn v2_tr_d(r: u64) -> u64 {
    return pf_r64(r, V2_TRE, 32);
}

// Summary i of level k of trie t.
@span(return, V2_SE) fn v2_sp(t: u64, k: u64, i: u64) -> u64 {
    let r = v2_trp(t);
    let d = v2_tr_d(r);
    if k > d || d > V2_DMAX || i >= v2_p16(k) {
        exit(V2_HALT);
    }
    let off = pf_r64(r, V2_TRE, 48);
    if v2_lv == 0 || off > V2_LVB {
        exit(V2_HALT);
    }
    return mpt_sl(v2_lv, V2_LVB, wadd(off, wmul(wadd(v2_lbase(k), i), V2_SE)), V2_SE);
}

// TT page j of trie t: pid u32 | cs u32 | dirty u64.
@span(return, 16) fn v2_ttp(t: u64, j: u64) -> u64 {
    let r = v2_trp(t);
    if j >= pf_r64(r, V2_TRE, 64) || v2_tt == 0 {
        exit(V2_HALT);
    }
    let off = pf_r64(r, V2_TRE, 72);
    if off >= V2_TTCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_tt, V2_TTB, wmul(wadd(off, j), 16), 16);
}

@span(owner, 32) fn v2_trie_find(owner: u64) -> u64 {
    let lo = 0;
    let hi = v2_ntso;
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        let t = v2_u32(2, mid);
        let c = pf_cmp(v2_trp(t), owner);
        if c == 1 {
            return t;
        }
        if c == 0 {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    return V2_NONE;
}

// A fresh trie (zeroed summaries: every one EMPTY) of depth d for owner
// (kind 0), or the account trie (kind 1, t = 0, at open or create).
@span(owner, 32) fn v2_trie_new(owner: u64, kind: u64, d: u64) -> u64 {
    if d > V2_DMAX || v2_ntr >= V2_TCAP {
        return v2_halt(V2_HALT + 3);
    }
    let t = v2_ntr;
    v2_ntr = v2_ntr + 1;
    let ents = 0;
    let ttn = 0;
    if d >= 1 {
        ents = v2_lbase(d + 1);
        ttn = (v2_p16(d) + V2_TPP - 1) / V2_TPP;
    }
    let bytes = ents * V2_SE;
    if v2_lvhw > V2_LVB || bytes > V2_LVB - v2_lvhw || v2_tthw > V2_TTCAP || ttn > V2_TTCAP - v2_tthw {
        return v2_halt(V2_HALT + 4);
    }
    if v2_lv == 0 {
        exit(V2_HALT);
    }
    let r = v2_trp(t);
    v2_cp32(r, owner);
    pf_w64(r, V2_TRE, 32, d);
    pf_w64(r, V2_TRE, 40, kind);
    pf_w64(r, V2_TRE, 48, v2_lvhw);
    pf_w64(r, V2_TRE, 56, ents);
    pf_w64(r, V2_TRE, 64, ttn);
    pf_w64(r, V2_TRE, 72, v2_tthw);
    pf_w64(r, V2_TRE, 80, 1);
    if bytes > 0 {
        pf_zero(mpt_sl(v2_lv, V2_LVB, v2_lvhw, bytes), bytes);
    }
    let j = 0;
    while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
        let e = v2_ttp(t, j);
        pf_w64(e, 16, 0, 0);
        pf_w64(e, 16, 8, 1);
        j = j + 1;
    }
    let nh = v2_lvhw + bytes;
    let nt = v2_tthw + ttn;
    if nh > V2_LVB || nt > V2_TTCAP {
        return v2_halt(V2_HALT + 4);
    }
    v2_lvhw = nh;
    v2_tthw = nt;
    if kind == 0 {
        v2_tso_add(t);
    }
    return t;
}

// t into the owner-sorted list of live storage tries.
fn v2_tso_add(t: u64) -> u64 {
    if v2_ntso >= 65536 {
        return v2_halt(V2_HALT + 3);
    }
    let i = v2_ntso;
    let it = 0;
    while i > 0 && it < 65536 fuel 65536 {
        it = it + 1;
        let u = v2_u32(2, i - 1);
        if pf_cmp(v2_trp(u), v2_trp(t)) != 2 {
            break;
        }
        v2_u32w(2, i, u);
        i = i - 1;
    }
    v2_u32w(2, i, t);
    v2_ntso = v2_ntso + 1;
    return 0;
}

// Trie t dropped (its owner was wiped or it was rebuilt): out of the list,
// its TT pages freed with the commit.
fn v2_trie_drop(t: u64) -> u64 {
    let r = v2_trp(t);
    pf_w64(r, V2_TRE, 80, 0);
    let ttn = pf_r64(r, V2_TRE, 64);
    let j = 0;
    while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
        let e = v2_ttp(t, j);
        v2_pfree_later(pf_r32(e, 16, 0));
        j = j + 1;
    }
    // free the LEAF summaries' values
    let ents = pf_r64(r, V2_TRE, 56);
    let off = pf_r64(r, V2_TRE, 48);
    let i = 0;
    while i < ents && i < 1099511627776 fuel 1099511627776 {
        if v2_lv == 0 {
            exit(V2_HALT);
        }
        let s = mpt_sl(v2_lv, V2_LVB, wadd(off, wmul(i, V2_SE)), V2_SE);
        if load8(s + 64) == V2Kind.Leaf {
            v2_vfree(pf_r64(s, V2_SE, 72));
        }
        i = i + 1;
    }
    let k = 0;
    let found = 0;
    while k < v2_ntso && k < 65536 fuel 65536 {
        if v2_u32(2, k) == t {
            found = 1;
        }
        if found == 1 && k + 1 < v2_ntso {
            v2_u32w(2, k, v2_u32(2, k + 1));
        }
        k = k + 1;
    }
    if found == 1 && v2_ntso > 0 {
        v2_ntso = v2_ntso - 1;
    }
    return 0;
}

// --- values of LEAF summaries ---------------------------------------------------

var v2_undo_on: u64;

fn v2_valloc() -> u64 {
    let i = 0;
    if v2_nvf > 0 {
        v2_nvf = v2_nvf - 1;
        i = v2_u32(3, v2_nvf);
    } else {
        if v2_vhw >= V2_VCAP {
            return v2_halt(V2_HALT + 5);
        }
        i = v2_vhw;
        v2_vhw = v2_vhw + 1;
    }
    if v2_undo_on == 1 {
        if v2_nua >= V2_VCAP {
            return v2_halt(V2_HALT + 5);
        }
        v2_u32w(4, v2_nua, i);
        v2_nua = v2_nua + 1;
    }
    return i;
}

fn v2_vfree(i: u64) -> u64 {
    if v2_nvf >= V2_VCAP || i >= V2_VCAP {
        return v2_halt(V2_HALT + 5);
    }
    v2_u32w(3, v2_nvf, i);
    v2_nvf = v2_nvf + 1;
    return 0;
}

// --- summaries ------------------------------------------------------------------
// RAM (V2_SE): 0 hash 32 | 32 key 32 | 64 kind u8 | 65 lcp u8 | 66 known u8
// | 68 cnt u32 | 72 value slot u64 (LEAF: vlen u64 | value RLP).
// known 0: a level-D summary read from a TT page whose key (NODE with lcp
// > D) or value (LEAF) is not loaded yet (v2_lazy).

@total @span(s, V2_SE) fn v2_s_kind(s: u64) -> V2Kind {
    return V2Kind(load8(s + 64));
}

@total @span(s, V2_SE) fn v2_s_lcp(s: u64) -> u64 {
    return load8(s + 65);
}

@total @span(s, V2_SE) fn v2_s_cnt(s: u64) -> u64 {
    return pf_r32(s, V2_SE, 68);
}

@total @span(d, V2_SE, s, V2_SE) fn v2_s_cp(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        store64(d + 8 * i, load64(s + 8 * i));
        i = i + 1;
    }
    return 0;
}

// Undo record: trie u64 | level u64 | index u64 | old summary (80) at 24.
// Summary i of level k of trie t becomes src (with an undo record when a
// pending root is open); a LEAF it replaced frees its value now, or with
// the commit when the root may be undone.
@span(src, V2_SE) fn v2_lv_put(t: u64, k: u64, i: u64, src: u64) -> u64 {
    let s = v2_sp(t, k, i);
    if v2_undo_on == 1 {
        if v2_nun >= V2_UCAP {
            return v2_halt(V2_HALT + 6);
        }
        let u = v2_up(v2_nun);
        pf_w64(u, V2_UE, 0, t);
        pf_w64(u, V2_UE, 8, k);
        pf_w64(u, V2_UE, 16, i);
        v2_s_cp(mpt_sl(u, V2_UE, 24, V2_SE), s);
        v2_nun = v2_nun + 1;
        if v2_s_kind(s) == V2Kind.Leaf {
            if v2_nuf >= V2_VCAP {
                return v2_halt(V2_HALT + 5);
            }
            v2_u32w(5, v2_nuf, pf_r64(s, V2_SE, 72));
            v2_nuf = v2_nuf + 1;
        }
    } else if v2_s_kind(s) == V2Kind.Leaf {
        v2_vfree(pf_r64(s, V2_SE, 72));
    }
    v2_s_cp(s, src);
    return 0;
}

// The pending root's summary changes undone (newest first).
fn v2_undo() -> u64 {
    return v2_undo_to(v2_ubn, v2_uba, v2_ubf);
}

// The summary changes above marks (n undo entries, a values allocated, f
// values freed) undone, newest first.
fn v2_undo_to(n0: u64, a0: u64, f0: u64) -> u64 {
    if n0 > v2_nun || a0 > v2_nua || f0 > v2_nuf {
        return v2_halt(V2_HALT + 24);
    }
    let n = v2_nun;
    let j = n0;
    while j < n && j < V2_UCAP fuel V2_UCAP {
        let u = v2_up(wsub(wsub(wadd(n, n0), 1), j));
        let s = v2_sp(pf_r64(u, V2_UE, 0), pf_r64(u, V2_UE, 8), pf_r64(u, V2_UE, 16));
        v2_s_cp(s, mpt_sl(u, V2_UE, 24, V2_SE));
        j = j + 1;
    }
    v2_nun = n0;
    let i = a0;
    while i < v2_nua && i < V2_VCAP fuel V2_VCAP {
        v2_vfree(v2_u32(4, i));
        i = i + 1;
    }
    v2_nua = a0;
    v2_nuf = f0;
    return 0;
}

// Kept segments (store/v2_wal.tl's unfinalized layers): the summary
// changes of rooted batches kept below these marks; v2_undo stops at them.
@range(4194305) var v2_ubn: u64;
@range(4194305) var v2_uba: u64;
@range(4194305) var v2_ubf: u64;

// No kept segment: v2_undo undoes every change in the log.
@total fn v2_seg_clear() -> u64 {
    v2_ubn = 0;
    v2_uba = 0;
    v2_ubf = 0;
    return 0;
}

// The open changes become a kept segment: v2_undo stops above them.
@total fn v2_seg_base() -> u64 {
    v2_ubn = v2_nun;
    v2_uba = v2_nua;
    v2_ubf = v2_nuf;
    return 0;
}

// The kept segments above marks (n, a, f) undone (their layers popped).
fn v2_seg_pop(n0: u64, a0: u64, f0: u64) -> u64 {
    if n0 > V2_UCAP || a0 > V2_VCAP || f0 > V2_VCAP {
        return v2_halt(V2_HALT + 24);
    }
    v2_ubn = 0;
    v2_uba = 0;
    v2_ubf = 0;
    v2_undo_to(n0, a0, f0);
    v2_ubn = n0;
    v2_uba = a0;
    v2_ubf = f0;
    return 0;
}

// The bottom kept segment (marks n, a, f) made permanent, as v2_undo_keep
// does for the whole log; the segments above it move down.
fn v2_seg_keep(n0: u64, a0: u64, f0: u64) -> u64 {
    if n0 > v2_ubn || a0 > v2_uba || f0 > v2_ubf {
        return v2_halt(V2_HALT + 24);
    }
    let j = 0;
    while j < n0 && j < V2_UCAP fuel V2_UCAP {
        v2_undo_tt(v2_up(j));
        j = j + 1;
    }
    let i = 0;
    while i < f0 && i < V2_VCAP fuel V2_VCAP {
        v2_vfree(v2_u32(5, i));
        i = i + 1;
    }
    let k = n0;
    while k < v2_nun && k < V2_UCAP fuel V2_UCAP {
        rlp_copy_from(v2_up(wsub(k, n0)), V2_UE, 0, v2_up(k), V2_UE, 0, V2_UE);
        k = k + 1;
    }
    let q = a0;
    while q < v2_nua && q < V2_VCAP fuel V2_VCAP {
        v2_u32w(4, wsub(q, a0), v2_u32(4, q));
        q = q + 1;
    }
    let r = f0;
    while r < v2_nuf && r < V2_VCAP fuel V2_VCAP {
        v2_u32w(5, wsub(r, f0), v2_u32(5, r));
        r = r + 1;
    }
    if n0 > v2_nun || a0 > v2_nua || f0 > v2_nuf {
        return v2_halt(V2_HALT + 24);
    }
    v2_nun = v2_nun - n0;
    v2_nua = v2_nua - a0;
    v2_nuf = v2_nuf - f0;
    v2_ubn = v2_ubn - n0;
    v2_uba = v2_uba - a0;
    v2_ubf = v2_ubf - f0;
    return 0;
}

// Undo entry u's TT page dirty when it changed a bucket summary.
@span(u, V2_UE) fn v2_undo_tt(u: u64) -> u64 {
    let t = pf_r64(u, V2_UE, 0);
    let k = pf_r64(u, V2_UE, 8);
    let r = v2_trp(t);
    if k == v2_tr_d(r) && k >= 1 && pf_r64(r, V2_TRE, 80) == 1 {
        let e = v2_ttp(t, pf_r64(u, V2_UE, 16) / V2_TPP);
        pf_w64(e, 16, 8, 1);
    }
    return 0;
}

// The pending root's summary changes kept (the commit): values they
// replaced freed, their TT pages dirty.
fn v2_undo_keep() -> u64 {
    let j = 0;
    while j < v2_nun && j < V2_UCAP fuel V2_UCAP {
        let u = v2_up(j);
        let t = pf_r64(u, V2_UE, 0);
        let k = pf_r64(u, V2_UE, 8);
        let r = v2_trp(t);
        if k == v2_tr_d(r) && k >= 1 && pf_r64(r, V2_TRE, 80) == 1 {
            let e = v2_ttp(t, pf_r64(u, V2_UE, 16) / V2_TPP);
            pf_w64(e, 16, 8, 1);
        }
        j = j + 1;
    }
    v2_nun = 0;
    let i = 0;
    while i < v2_nuf && i < V2_VCAP fuel V2_VCAP {
        v2_vfree(v2_u32(5, i));
        i = i + 1;
    }
    v2_nuf = 0;
    v2_nua = 0;
    return 0;
}

// --- trie nodes -----------------------------------------------------------------

// The hex-prefix RLP string of nibbles [s, e) of key k (leaf 1: a leaf's
// path) at buf[off..]: its length.
@span(buf, cap, k, 32) fn v2_hp(buf: u64, cap: u64, off: Off, k: u64, s: u64, e: u64, leaf: u64) -> u64 {
    if s > e || e > 64 {
        return v2_halt(V2_HALT + 7);
    }
    let n = e - s;
    let fl = 0;
    if leaf == 1 {
        fl = 2;
    }
    let o = 1;
    let i = s;
    if n % 2 == 1 {
        v2_hpb[0] = ((fl + 1) << 4) | pf_nib(k, s);
        i = s + 1;
    } else {
        v2_hpb[0] = fl << 4;
    }
    while i + 1 < e && o < 33 fuel 33 {
        v2_hpb[o] = (pf_nib(k, i) << 4) | pf_nib(k, i + 1);
        o = o + 1;
        i = i + 2;
    }
    return rlp_put_bytes_s(buf, cap, off, bufaddr(v2_hpb), o);
}

// The reference (33 bytes at out: a hash string, or the node when under 32
// bytes) of the leaf with key k and value RLP v (vl bytes) at depth d: its
// length. force 1: out holds keccak of the node (a root).
@span(k, 32, v, vl, out, 33) fn v2_leaf_ref(k: u64, v: u64, vl: u64, d: u64, out: u64, force: u64) -> u64 {
    if vl > V2_VMAX {
        return v2_halt(V2_HALT + 7);
    }
    let nb = bufaddr(v2_nodeb);
    let h = v2_hp(nb, 640, 3, k, d, 64, 1);
    let l = rlp_put_bytes_s(nb, 640, 3 + h, v, vl);
    let pl = wadd(h, l);
    let pp = mpt_sl(nb, 640, 3, pl);
    let n = mpt_wrap_s(nb, 640, 320, pp, pl);
    let node = mpt_sl(nb, 640, 320, n);
    if force == 1 {
        store8(out, 0xa0);
        st_keccak256(node, n, out + 1);
        return 33;
    }
    return mpt_ref(out, node, n);
}

// The reference of the extension at depth d over nibbles [d, e) of k to the
// branch hash h: its length (always a hash: the node is over 32 bytes).
@span(k, 32, h, 32, out, 33) fn v2_ext_ref(k: u64, h: u64, d: u64, e: u64, out: u64, force: u64) -> u64 {
    let nb = bufaddr(v2_nodeb);
    let hl = v2_hp(nb, 640, 3, k, d, e, 0);
    if hl > 40 {
        return v2_halt(V2_HALT + 7);
    }
    store8(nb + 3 + hl, 0xa0);
    rlp_copy_from(nb, 640, 4 + hl, h, 32, 0, 32);
    let pl = hl + 33;
    let pp = mpt_sl(nb, 640, 3, pl);
    let n = mpt_wrap_s(nb, 640, 320, pp, pl);
    let node = mpt_sl(nb, 640, 320, n);
    if force == 1 || n >= 32 {
        store8(out, 0xa0);
        st_keccak256(node, n, out + 1);
        return 33;
    }
    return mpt_ref(out, node, n);
}

// The reference of summary s placed at depth d (a branch's child at nibble
// d - 1, or the root at 0 with force): its length; EMPTY gives 0x80.
@span(s, V2_SE, out, 33) fn v2_sref(s: u64, d: u64, out: u64, force: u64) -> u64 {
    let kind = v2_s_kind(s);
    if kind == V2Kind.Empty {
        store8(out, 0x80);
        return 1;
    }
    if kind == V2Kind.Leaf {
        let vp = v2_vp(pf_r64(s, V2_SE, 72));
        let vl = pf_r64(vp, V2_VE, 0);
        if vl > V2_VMAX {
            return v2_halt(V2_HALT + 7);
        }
        return v2_leaf_ref(mpt_sl(s, V2_SE, 32, 32), mpt_sl(vp, V2_VE, 8, vl), vl, d, out, force);
    }
    let lcp = v2_s_lcp(s);
    if lcp < d {
        return v2_halt(V2_HALT + 8);
    }
    if lcp == d {
        store8(out, 0xa0);
        rlp_copy_from(out, 33, 1, s, V2_SE, 0, 32);
        return 33;
    }
    return v2_ext_ref(mpt_sl(s, V2_SE, 32, 32), s, d, lcp, out, force);
}

// The root hash of summary s at depth 0.
@span(s, V2_SE, out, 32) fn v2_sroot(s: u64, out: u64) -> u64 {
    if v2_s_kind(s) == V2Kind.Empty {
        v2_cp32(out, bufaddr(v2_eroot));
        return 0;
    }
    v2_sref(s, 0, bufaddr(v2_ref), 1);
    rlp_copy_from(out, 32, 0, bufaddr(v2_ref), 33, 1, 32);
    return 0;
}

// The branch at depth lvl whose payload (children's references and the
// empty value) is pn bytes of v2_payp(lvl): its hash to out.
@span(out, 32) fn v2_branch_hash(lvl: u64, pn: u64, out: u64) -> u64 {
    if pn > 560 {
        return v2_halt(V2_HALT + 7);
    }
    let p = v2_payp(lvl);
    let nb = bufaddr(v2_nodeb);
    let n = mpt_wrap_s(nb, 640, 0, mpt_sl(p, 600, 0, pn), pn);
    st_keccak256(mpt_sl(nb, 640, 0, n), n, out);
    v2_rehash = wadd(v2_rehash, 1);
    return 0;
}

// Append ref (rl bytes) to the payload of level lvl at pn: the new length.
@span(ref, 33) fn v2_pay_add(lvl: u64, pn: u64, ref: u64, rl: u64) -> u64 {
    if rl > 33 || pn > 560 {
        return v2_halt(V2_HALT + 7);
    }
    rlp_copy_from(v2_payp(lvl), 600, pn, ref, 33, 0, rl);
    return pn + rl;
}

// --- building a subtrie from sorted leaves --------------------------------------

var v2_bsum: [u8; 5280];          // 66 levels of a scratch summary
var v2_cref: [u8; 2178];          // 66 levels of a child reference

@span(return, V2_SE) fn v2_bs(lvl: u64) -> u64 {
    if lvl >= 66 {
        exit(V2_HALT);
    }
    return mpt_sl(bufaddr(v2_bsum), 5280, lvl * V2_SE, V2_SE);
}

@span(return, 33) fn v2_cr(lvl: u64) -> u64 {
    if lvl >= 66 {
        exit(V2_HALT);
    }
    return mpt_sl(bufaddr(v2_cref), 2178, lvl * 33, 33);
}

@span(lr, V2_LR) fn v2_lr_vl(lr: u64) -> u64 {
    let vl = pf_r64(lr, V2_LR, 32);
    if vl > V2_VMAX {
        return v2_halt(V2_HALT + 7);
    }
    return vl;
}

// The summary of leaves [lo, hi) of array a (sorted, distinct keys sharing
// their first d nibbles) at depth d, into out. A LEAF takes a value slot.
@rec(66) @span(out, V2_SE) fn v2_build(r: u64, a: u64, lo: u64, hi: u64, d: u64, out: u64) -> u64 {
    pf_zero(out, V2_SE);
    if hi <= lo {
        return 0;
    }
    let n = hi - lo;
    let l0 = v2_lrp(a, lo);
    if n == 1 {
        let vl = v2_lr_vl(l0);
        let vi = v2_valloc();
        let vp = v2_vp(vi);
        pf_w64(vp, V2_VE, 0, vl);
        rlp_copy_from(vp, V2_VE, 8, l0, V2_LR, 40, vl);
        v2_cp32(mpt_sl(out, V2_SE, 32, 32), l0);
        store8(out + 64, V2Kind.Leaf);
        store8(out + 65, 64);
        store8(out + 66, 1);
        pf_w32(out, V2_SE, 68, 1);
        pf_w64(out, V2_SE, 72, vi);
        return 0;
    }
    if r == 0 {
        return v2_halt(V2_HALT + 9);
    }
    let lcp = pf_lcpn(l0, v2_lrp(a, hi - 1));
    if lcp >= 63 || lcp < d {
        return v2_halt(V2_HALT + 10);
    }
    let pn = 0;
    let i = lo;
    let c = 0;
    while c < 16 fuel 16 {
        let j = i;
        let it = 0;
        while j < hi && pf_nib(v2_lrp(a, j), lcp) == c && it < V2_LRCAP fuel V2_LRCAP {
            j = j + 1;
            it = it + 1;
        }
        let cr = v2_cr(lcp);
        if j == i {
            store8(cr, 0x80);
            pn = v2_pay_add(lcp, pn, cr, 1);
        } else if wsub(j, i) == 1 {
            let li = v2_lrp(a, i);
            let vl2 = v2_lr_vl(li);
            let lv = mpt_sl(li, V2_LR, 40, vl2);
            let rl = v2_leaf_ref(li, lv, vl2, lcp + 1, cr, 0);
            pn = v2_pay_add(lcp, pn, cr, rl);
        } else {
            let cs = v2_bs(lcp + 1);
            v2_build(r - 1, a, i, j, lcp + 1, cs);
            let rl2 = v2_sref(cs, lcp + 1, cr, 0);
            pn = v2_pay_add(lcp, pn, cr, rl2);
        }
        i = j;
        c = c + 1;
    }
    let cr2 = v2_cr(lcp);
    store8(cr2, 0x80);
    pn = v2_pay_add(lcp, pn, cr2, 1);
    v2_branch_hash(lcp, pn, out);
    v2_cp32(mpt_sl(out, V2_SE, 32, 32), l0);
    store8(out + 64, V2Kind.Node);
    store8(out + 65, lcp);
    store8(out + 66, 1);
    pf_w32(out, V2_SE, 68, n & 0xFFFFFFFF);
    return 0;
}

// Summary i of level k of trie t recomputed from its 16 children.
fn v2_fix(t: u64, k: u64, i: u64) -> u64 {
    if k >= V2_DMAX {
        return v2_halt(V2_HALT);
    }
    let m = 0;
    let cnt = 0;
    let last = 0;
    let c = 0;
    while c < 16 fuel 16 {
        let ch = v2_sp(t, k + 1, i * 16 + c);
        if v2_s_kind(ch) != V2Kind.Empty {
            m = wadd(m, 1);
            cnt = wadd(cnt, v2_s_cnt(ch));
            last = c;
        }
        c = c + 1;
    }
    let out = bufaddr(v2_sum);
    pf_zero(out, V2_SE);
    if m == 1 {
        let one = v2_sp(t, k + 1, i * 16 + last);
        v2_lazy(t, k + 1, i * 16 + last);
        v2_s_cp(out, one);
        if v2_s_kind(one) == V2Kind.Leaf {
            let vi = v2_valloc();
            let src = v2_vp(pf_r64(one, V2_SE, 72));
            let dst = v2_vp(vi);
            rlp_copy_from(dst, V2_VE, 0, src, V2_VE, 0, V2_VE);
            pf_w64(out, V2_SE, 72, vi);
        } else if v2_s_lcp(one) == k + 1 && v2_canary != 3 {
            // the nibbles above the branch: this position's path
            let j = i * 16 + last;
            let key = mpt_sl(out, V2_SE, 32, 32);
            v2_zero32(key);
            let sh = 64 - 4 * (k + 1);
            pf_w64(key, 32, 0, 0);
            store8(key, (j << sh >> 56) & 255);
            store8(key + 1, (j << sh >> 48) & 255);
            store8(key + 2, (j << sh >> 40) & 255);
            store8(key + 3, (j << sh >> 32) & 255);
        }
    } else if m >= 2 {
        let pn = 0;
        let c2 = 0;
        while c2 < 16 fuel 16 {
            let ch2 = v2_sp(t, k + 1, i * 16 + c2);
            if v2_s_kind(ch2) != V2Kind.Empty {
                v2_lazy(t, k + 1, i * 16 + c2);
            }
            let rl = v2_sref(ch2, k + 1, bufaddr(v2_ref), 0);
            pn = v2_pay_add(k, pn, bufaddr(v2_ref), rl);
            c2 = c2 + 1;
        }
        v2_ref[0] = 0x80;
        pn = v2_pay_add(k, pn, bufaddr(v2_ref), 1);
        v2_branch_hash(k, pn, out);
        store8(out + 64, V2Kind.Node);
        store8(out + 65, k & 255);
        store8(out + 66, 1);
        pf_w32(out, V2_SE, 68, cnt & 0xFFFFFFFF);
    }
    pf_w32(out, V2_SE, 68, cnt & 0xFFFFFFFF);
    v2_lv_put(t, k, i, out);
    return 0;
}


// --- leaves of the committed state ----------------------------------------------

@span(return, 96) fn v2_decr(i: u64) -> u64 {
    if v2_dec == 0 || i >= 10922 {
        exit(V2_HALT);
    }
    return mpt_sl(v2_dec, 1048576, i * 96, 96);
}

@span(return, PF_AR) fn v2_deca(i: u64) -> u64 {
    if v2_dec == 0 || i >= 5041 {
        exit(V2_HALT);
    }
    return mpt_sl(v2_dec, 1048576, i * PF_AR, PF_AR);
}

// Page pg of index x (FS pages of owner) decoded into v2_dec (96-byte slot
// records, or PF_AR account records): the count, or 0 when it is corrupt.
@span(pg, 4096, owner, 32) fn v2_decode(x: V2Idx, pg: u64, owner: u64) -> u64 {
    if x == V2Idx.Fs {
        if pf_cmp(mpt_sl(pg, 4096, 16, 32), owner) != 1 {
            v2_corrupt(2);
            return 0;
        }
        if v2_dec == 0 {
            exit(V2_HALT);
        }
        // pg came through v2_pget, which checked its kind and checksum
        let d = pf_fs_decode_v(pg, 4096, v2_dec, 1048576, 96);
        if d == PF_BAD {
            v2_corrupt(2);
            return 0;
        }
        return d;
    }
    if v2_dec == 0 {
        exit(V2_HALT);
    }
    let d2 = pf_fa_decode_v(pg, 4096, v2_dec, 1048576);
    if d2 == PF_BAD {
        v2_corrupt(2);
        return 0;
    }
    return d2;
}

// The account leaf value (RLP list) of account record ar into lr's value.
@span(ar, PF_AR, lr, V2_LR) fn v2_ar_lr(ar: u64, lr: u64) -> u64 {
    let vl = pf_leaf_val(ar, PF_AR, 1);
    if vl > V2_VMAX {
        return v2_halt(V2_HALT + 7);
    }
    v2_cp32(lr, ar);
    pf_w64(lr, V2_LR, 32, vl);
    rlp_copy_from(lr, V2_LR, 40, bufaddr(pf_ev), 160, 0, vl);
    return 0;
}

// The storage leaf of slot record r (hslot, value) into lr.
@span(r, 64, lr, V2_LR) fn v2_sr_lr(r: u64, lr: u64) -> u64 {
    v2_cp32(lr, r);
    let vl = rlp_put_uint_be_s(lr, V2_LR, 40, mpt_sl(r, 64, 32, 32), 32);
    pf_w64(lr, V2_LR, 32, vl);
    return 0;
}

// The position of owner's first page in index x (k1), or V2X_NONE.
fn v2_first(x: V2Idx, k1: u64) -> u64 {
    let pos = v2x_find(x, k1, 0);
    if pos == V2X_NONE {
        pos = v2x_next(x, V2X_NONE);
    } else if v2x_k1(v2x_at(x, pos)) != k1 {
        pos = v2x_next(x, pos);
    }
    if pos == V2X_NONE {
        return V2X_NONE;
    }
    if v2x_k1(v2x_at(x, pos)) != k1 {
        return V2X_NONE;
    }
    return pos;
}

// The leaves of index x (FS: owner's slots; FA: accounts) in the committed
// state whose keys' first 8 bytes lie in [lo8, hi8], into leaf array 0
// from n: the new count. With delta layers (store/v2_delta.tl) the pages'
// leaves go under the layers' (arrays 1 and 2 are scratch then).
@span(owner, 32) fn v2_read_leaves(x: V2Idx, owner: u64, lo8: u64, hi8: u64, n: u64) -> u64 {
    if v2l_on() == 1 && n == 0 {
        let nc = v2l_leaves(x, owner, lo8, hi8);
        if nc > 0 || v2l_wipe == 1 {
            let na = 0;
            if v2l_wipe == 0 {
                na = v2_read_pages(1, x, owner, lo8, hi8, 0);
            }
            return v2l_apply(na, nc);
        }
    }
    return v2_read_pages(0, x, owner, lo8, hi8, n);
}

// The stored leaves of index x whose keys' first 8 bytes lie in [lo8,
// hi8], appended to leaf array a from n: the new count.
@span(owner, 32) fn v2_read_pages(a: u64, x: V2Idx, owner: u64, lo8: u64, hi8: u64, n: u64) -> u64 {
    let k1 = 0;
    if x == V2Idx.Fs {
        k1 = v2_k8(owner);
    }
    let pos = v2x_find(x, k1, lo8);
    if pos == V2X_NONE {
        pos = v2x_next(x, V2X_NONE);
    } else if v2x_k1(v2x_at(x, pos)) != k1 {
        pos = v2x_next(x, pos);
    }
    let m = n;
    let kind = PageKind.Fa;
    if x == V2Idx.Fs {
        kind = PageKind.Fs;
    }
    let it = 0;
    while pos != V2X_NONE && it < 4294967296 fuel 4294967296 {
        it = it + 1;
        let e = v2x_at(x, pos);
        if v2x_k1(e) != k1 || v2x_k2(e) > hi8 {
            break;
        }
        let pg = v2_pgb(0);
        if v2_pget(v2x_pid(e), v2x_cs(e), kind, pg) == 0 {
            return m;
        }
        let d = v2_decode(x, pg, owner);
        let i = 0;
        while i < d && i < 10922 fuel 10922 {
            if m >= V2_LRCAP {
                return v2_halt(V2_HALT + 11);
            }
            if x == V2Idx.Fs {
                let r = v2_decr(i);
                let k8 = v2_k8(r);
                if k8 >= lo8 && k8 <= hi8 {
                    v2_sr_lr(mpt_sl(r, 96, 0, 64), v2_lrp(a, m));
                    m = wadd(m, 1);
                }
            } else {
                let ar = v2_deca(i);
                let k8a = v2_k8(ar);
                if k8a >= lo8 && k8a <= hi8 {
                    v2_ar_lr(ar, v2_lrp(a, m));
                    m = wadd(m, 1);
                }
            }
            i = i + 1;
        }
        pos = v2x_next(x, pos);
    }
    return m;
}

// The bucket's key range: [lo8, hi8] of the first 8 bytes for prefix b of
// d nibbles.
@total fn v2_lo8(b: u64, d: u64) -> u64 {
    if d == 0 || d > 15 {
        return 0;
    }
    return b << (64 - 4 * d);
}

@total fn v2_hi8(b: u64, d: u64) -> u64 {
    if d == 0 || d > 15 {
        return 18446744073709551615;
    }
    let sh = 64 - 4 * d;
    return (b << sh) | ((1 << sh) - 1);
}

// Level D's summary i of trie t with its key and value loaded (a summary
// read from a TT page names only its hash or key): rebuilt from the
// bucket's leaves.
fn v2_lazy(t: u64, k: u64, i: u64) -> u64 {
    let s = v2_sp(t, k, i);
    if load8(s + 66) == 1 || v2_s_kind(s) == V2Kind.Empty {
        return 0;
    }
    let r = v2_trp(t);
    let d = v2_tr_d(r);
    let x = V2Idx.Fs;
    if pf_r64(r, V2_TRE, 40) == 1 {
        x = V2Idx.Fa;
    }
    let n = v2_read_leaves(x, r, v2_lo8(i, d), v2_hi8(i, d), 0);
    let sv = v2_undo_on;
    v2_undo_on = 0;
    let bs = v2_bs(0);
    v2_build(66, 0, 0, n, d, bs);
    v2_undo_on = sv;
    // the rebuilt summary must be the stored one
    if v2_s_kind(bs) != v2_s_kind(s) || v2_s_cnt(bs) != v2_s_cnt(s) {
        v2_corrupt(2);
    }
    if v2_s_kind(bs) == V2Kind.Node && v2_eq32(bs, s) == 0 {
        v2_corrupt(2);
    }
    if v2_s_kind(bs) == V2Kind.Leaf && v2_eq32(mpt_sl(bs, V2_SE, 32, 32), mpt_sl(s, V2_SE, 32, 32)) == 0 {
        v2_corrupt(2);
    }
    v2_s_cp(s, bs);
    return 0;
}

// --- reads --------------------------------------------------------------------

// Account record ar (PF_AR) into eng_account's layout at dst (136 bytes).
@span(ar, PF_AR, dst, 136) fn v2_ar_out(ar: u64, dst: u64) -> u64 {
    let fl = load8(ar + 72);
    store64(dst, pf_r64(ar, PF_AR, 32));
    rlp_copy_from(dst, 136, 8, ar, PF_AR, 40, 32);
    if fl & 1 != 0 {
        rlp_copy_from(dst, 136, 40, ar, PF_AR, 80, 32);
    } else {
        rlp_copy_from(dst, 136, 40, bufaddr(v2_kempty), 32, 0, 32);
    }
    if fl & 2 != 0 {
        rlp_copy_from(dst, 136, 72, ar, PF_AR, 112, 32);
    } else {
        rlp_copy_from(dst, 136, 72, bufaddr(v2_eroot), 32, 0, 32);
    }
    if fl & 4 != 0 {
        rlp_copy_from(dst, 136, 104, ar, PF_AR, 144, 32);
    } else {
        v2_zero32(dst + 104);
    }
    return 0;
}

// The stored account record of haddr hk into v2_rec (PF_AR): 1, or 0.
@span(hk, 32) fn v2_acct_rec(hk: u64) -> u64 {
    if v2l_on() == 1 {
        let f = v2l_acct(hk);
        if f == 1 {
            return 1;
        }
        if f == 2 {
            return 0;
        }
    }
    return v2_acct_page(hk);
}

// The account record of haddr hk on the pages alone into v2_rec: 1, or 0.
@span(hk, 32) fn v2_acct_page(hk: u64) -> u64 {
    let pos = v2x_find(V2Idx.Fa, 0, v2_k8(hk));
    if pos == V2X_NONE {
        return 0;
    }
    let e = v2x_at(V2Idx.Fa, pos);
    let pg = v2_pgb(0);
    if v2_pget(v2x_pid(e), v2x_cs(e), PageKind.Fa, pg) == 0 {
        return 0;
    }
    let d = v2_decode(V2Idx.Fa, pg, hk);
    let i = 0;
    while i < d && i < 5041 fuel 5041 {
        let ar = v2_deca(i);
        if v2_eq32(ar, hk) == 1 {
            rlp_copy_from(bufaddr(v2_rec), 256, 0, ar, PF_AR, 0, PF_AR);
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

@span(addr, 20, dst, 136) fn v2_account(addr: u64, dst: u64) -> u64 {
    if v2_isopen == 0 {
        return 0;
    }
    st_keccak256(addr, 20, bufaddr(v2_hk));
    if v2_acct_rec(bufaddr(v2_hk)) == 0 {
        return 0;
    }
    v2_ar_out(mpt_sl(bufaddr(v2_rec), 256, 0, PF_AR), dst);
    return 1;
}

// --- slots of one owner, by hashed slot ------------------------------------------
// An open-addressing table of hashed slots, each naming an entry j of a
// caller's array (tab: tb bytes of 48-byte cells, a power of two of them;
// a cell is the hashed slot, j, then 1 when used), and v2q_scan, which
// copies the store's value of every slot of an owner that the table names
// into its entry. node/state_disk2_hot.tl holds the expiring-nonce
// precompile's ring and seen slots this way.
const V2Q_E = 48;
const V2Q_MAXC = 4294967296;        // cells at most
var v2q_db: u64;                    // a page's decoded records (524288 bytes)

// The cell of hs in tab: its own, or the empty one where it goes; the
// cell count when the table is full or not a power of two.
@span(tab, tb, hs, 32) fn v2q_find(tab: u64, tb: u64, hs: u64) -> u64 {
    let cap = tb / V2Q_E;
    if cap == 0 || cap > V2Q_MAXC || (cap & (cap - 1)) != 0 {
        return cap;
    }
    let i = pf_r64(hs, 32, 0) & (cap - 1);
    let n = 0;
    while n < cap fuel 4294967296 {
        if i >= cap {
            return cap;
        }
        let c = mpt_sl(tab, tb, i * V2Q_E, V2Q_E);
        if pf_r64(c, V2Q_E, 40) == 0 || pf_cmp(mpt_sl(c, V2Q_E, 0, 32), hs) == 1 {
            return i;
        }
        i = (i + 1) & (cap - 1);
        n = n + 1;
    }
    return cap;
}

// hs's entry in tab, or V2_NONE.
@span(tab, tb, hs, 32) fn v2q_get(tab: u64, tb: u64, hs: u64) -> u64 {
    let cap = tb / V2Q_E;
    let i = v2q_find(tab, tb, hs);
    if i >= cap {
        return V2_NONE;
    }
    let c = mpt_sl(tab, tb, i * V2Q_E, V2Q_E);
    if pf_r64(c, V2Q_E, 40) == 0 {
        return V2_NONE;
    }
    return pf_r64(c, V2Q_E, 32);
}

// hs names entry j in tab: 1, or 0 when the table is full.
@span(tab, tb, hs, 32) fn v2q_put(tab: u64, tb: u64, hs: u64, j: u64) -> u64 {
    let cap = tb / V2Q_E;
    let i = v2q_find(tab, tb, hs);
    if i >= cap {
        return 0;
    }
    let c = mpt_sl(tab, tb, i * V2Q_E, V2Q_E);
    v2_cp32(mpt_sl(c, V2Q_E, 0, 32), hs);
    pf_w64(c, V2Q_E, 32, j);
    pf_w64(c, V2Q_E, 40, 1);
    return 1;
}

// hs out of tab (linear probing's backward shift, so no cell is left
// marked deleted): the entry it named, or V2_NONE when it was not there.
@span(tab, tb, hs, 32) fn v2q_del(tab: u64, tb: u64, hs: u64) -> u64 {
    let cap = tb / V2Q_E;
    let i = v2q_find(tab, tb, hs);
    if i >= cap {
        return V2_NONE;
    }
    let c = mpt_sl(tab, tb, i * V2Q_E, V2Q_E);
    if pf_r64(c, V2Q_E, 40) == 0 {
        return V2_NONE;
    }
    let j = pf_r64(c, V2Q_E, 32);
    if cap > V2Q_MAXC {
        return V2_NONE;
    }
    let hole = i;
    let k = (i + 1) & (cap - 1);
    let n = 0;
    while n < cap fuel 4294967296 {
        if hole >= cap || k >= cap {
            return j;
        }
        let ck = mpt_sl(tab, tb, k * V2Q_E, V2Q_E);
        if pf_r64(ck, V2Q_E, 40) == 0 {
            break;
        }
        // ck's home: it moves into the hole unless its home lies
        // cyclically in (hole, k]
        let h = pf_r64(ck, V2Q_E, 0) & (cap - 1);
        let stay = 0;
        if hole <= k {
            if hole < h && h <= k {
                stay = 1;
            }
        } else if hole < h || h <= k {
            stay = 1;
        }
        if stay == 0 {
            let ch = mpt_sl(tab, tb, hole * V2Q_E, V2Q_E);
            v2_cp32(mpt_sl(ch, V2Q_E, 0, 32), mpt_sl(ck, V2Q_E, 0, 32));
            pf_w64(ch, V2Q_E, 32, pf_r64(ck, V2Q_E, 32));
            pf_w64(ch, V2Q_E, 40, 1);
            hole = k;
        }
        k = (k + 1) & (cap - 1);
        n = n + 1;
    }
    let cz = mpt_sl(tab, tb, hole * V2Q_E, V2Q_E);
    pf_zero(cz, V2Q_E);
    return j;
}

@span(vals, vb, v, 32) fn v2q_set(vals: u64, vb: u64, j: u64, v: u64) -> u64 {
    if j == V2_NONE || j >= vb / 32 {
        return 0;
    }
    v2_cp32(mpt_sl(vals, vb, j * 32, 32), v);
    return 1;
}

// Every slot of owner hk in the store's view (its slot pages, then the live
// delta layers oldest first) that tab names: its value into vals (entry j
// at vals[32 j]). The slots found, or V2_NONE when a page does not check or
// a layer wiped the owner.
@span(hk, 32, tab, tb, vals, vb) fn v2q_scan(hk: u64, tab: u64, tb: u64, vals: u64, vb: u64) -> u64 {
    if v2_isopen == 0 || v2q_db == 0 {
        return V2_NONE;
    }
    let found = 0;
    let k1 = v2_k8(hk);
    let pos = v2x_find(V2Idx.Fs, k1, 0);
    if pos == V2X_NONE {
        pos = v2x_next(V2Idx.Fs, V2X_NONE);
    } else if v2x_k1(v2x_at(V2Idx.Fs, pos)) != k1 {
        pos = v2x_next(V2Idx.Fs, pos);
    }
    let it = 0;
    while pos != V2X_NONE && it < 4294967296 fuel 4294967296 {
        it = it + 1;
        let e = v2x_at(V2Idx.Fs, pos);
        if v2x_k1(e) != k1 {
            break;
        }
        let pg = v2_pgb(7);
        if v2_pget(v2x_pid(e), v2x_cs(e), PageKind.Fs, pg) == 0 {
            return V2_NONE;
        }
        if pf_cmp(mpt_sl(pg, 4096, 16, 32), hk) == 1 {
            let d = pf_fs_decode_r(pg, 4096, mpt_sl(v2q_db, 524288, 0, 524288), 524288, 96);
            if d == PF_BAD {
                v2_corrupt(2);
                return V2_NONE;
            }
            let i = 0;
            while i < d && i < 5461 fuel 5461 {
                let r = mpt_sl(v2q_db, 524288, 96 * i, 96);
                if v2q_set(vals, vb, v2q_get(tab, tb, mpt_sl(r, 96, 0, 32)), mpt_sl(r, 96, 32, 32)) == 1 {
                    found = wadd(found, 1);
                }
                i = i + 1;
            }
        }
        pos = v2x_next(V2Idx.Fs, pos);
    }
    let l = 0;
    while l < v2l_count() && l < 4096 fuel 4096 {
        if v2l_wiped(l, hk) == 1 {
            return V2_NONE;
        }
        let p = v2l_slo(l, hk, 0);
        let it2 = 0;
        while p < v2l_ns(l) && it2 < 268435456 fuel 268435456 {
            it2 = it2 + 1;
            let r2 = v2l_se(l, p);
            if v2_eq32(r2, hk) == 0 {
                break;
            }
            if v2q_set(vals, vb, v2q_get(tab, tb, mpt_sl(r2, V2_SSE, 32, 32)), mpt_sl(r2, V2_SSE, 64, 32)) == 1 {
                found = wadd(found, 1);
            }
            p = p + 1;
        }
        l = l + 1;
    }
    return found;
}

// v2_account of the finalized state alone: the kept (unfinalized) layers
// above it skipped (STATE_FILES=disk3's stored-storage check: a kept layer
// of another fork must not answer). 1 with the record at dst, or 0.
@span(addr, 20, dst, 136) fn v2_account_fin(addr: u64, dst: u64) -> u64 {
    if v2_isopen == 0 {
        return 0;
    }
    let hk = bufaddr(v2_hk);
    st_keccak256(addr, 20, hk);
    let l = v2l_fcount();
    if l > v2l_count() {
        l = v2l_count();
    }
    let it = 0;
    while l > 0 && it < V2L_LCAP fuel V2L_LCAP {
        l = l - 1;
        it = it + 1;
        let i = v2l_afind(l, hk);
        if i != V2_NONE {
            let e = v2l_ae(l, i);
            if pf_r64(e, V2L_AE, 216) == 0 {
                return 0;
            }
            rlp_copy_from(bufaddr(v2_rec), 256, 0, e, V2L_AE, 0, PF_AR);
            v2_ar_out(mpt_sl(bufaddr(v2_rec), 256, 0, PF_AR), dst);
            return 1;
        }
    }
    if v2_acct_page(hk) == 0 {
        return 0;
    }
    v2_ar_out(mpt_sl(bufaddr(v2_rec), 256, 0, PF_AR), dst);
    return 1;
}

@span(addr, 20, slot, 32, out, 32) fn v2_slot(addr: u64, slot: u64, out: u64) -> u64 {
    v2_zero32(out);
    if v2_isopen == 0 {
        return 0;
    }
    let hk = bufaddr(v2_hk);
    st_keccak256(addr, 20, hk);
    st_keccak256(slot, 32, bufaddr(v2_key));
    if v2l_on() == 1 && v2l_slot(hk, bufaddr(v2_key), out) == 1 {
        return 1 - v2_z32(out);
    }
    let k1 = v2_k8(hk);
    let pos = v2x_find(V2Idx.Fs, k1, v2_k8(bufaddr(v2_key)));
    if pos == V2X_NONE {
        return 0;
    }
    let e = v2x_at(V2Idx.Fs, pos);
    if v2x_k1(e) != k1 {
        return 0;
    }
    let pg = v2_pgb(0);
    if v2_pget(v2x_pid(e), v2x_cs(e), PageKind.Fs, pg) == 0 {
        return 0;
    }
    if pf_cmp(mpt_sl(pg, 4096, 16, 32), hk) != 1 {
        v2_corrupt(2);
        return 0;
    }
    let f = pf_fs_find(pg, 4096, bufaddr(v2_key), out);
    if f == PF_BAD {
        v2_corrupt(2);
        v2_zero32(out);
        return 0;
    }
    return f;
}

// The code with hash into dst[0..cap): len + 1, or 0 when absent; len + 1
// with nothing copied when len > cap.
@span(hash, 32, dst, cap) fn v2_code(hash: CodeHash, dst: u64, cap: u64) -> u64 {
    if v2l_on() == 1 {
        let lc = v2l_code(hash, dst, cap);
        if lc != 0 {
            return lc;
        }
    }
    let ci = v2_code_find(hash);
    if ci == V2_NONE {
        return 0;
    }
    let c = v2_cdp(ci);
    let len = pf_r64(c, V2_CE, 32);
    if len > cap {
        return wadd(len, 1);
    }
    let p0 = pf_r64(c, V2_CE, 40);
    let np = (len + 4047) / 4048;
    let j = 0;
    let off = 0;
    while j < np && j < V2_CPCAP fuel V2_CPCAP {
        if p0 >= V2_CPCAP || j >= V2_CPCAP - p0 || v2_cp == 0 {
            return v2_halt(V2_HALT);
        }
        let w = pf_r64(v2_cp, V2_CPB, (p0 + j) * 8);
        let pg = v2_pgb(2);
        if v2_pget(w & 0xFFFFFFFF, w >> 32, PageKind.Code, pg) == 0 {
            return 0;
        }
        let m = wsub(len, off);
        if m > 4048 {
            m = 4048;
        }
        rlp_copy_from(dst, cap, off, pg, 4096, 48, m);
        off = wadd(off, m);
        j = j + 1;
    }
    return len + 1;
}

// The index of the code with hash in the sorted code table, or V2_NONE.
@span(hash, 32) fn v2_code_find(hash: CodeHash) -> u64 {
    let lo = 0;
    let hi = v2_ncd;
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        let c = pf_cmp(v2_cdp(mid), hash);
        if c == 1 {
            return mid;
        }
        if c == 0 {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    return V2_NONE;
}

@total @span(out, 32) fn v2_root(out: u64) -> u64 {
    v2_cp32(out, bufaddr(v2_root_c));
    return 0;
}

@total fn v2_block() -> u64 {
    return v2_blk;
}

@span(dst, 256) fn v2_meta(dst: u64) -> u64 {
    let n = v2_metan;
    if n > 256 {
        return 0;
    }
    rlp_copy_from(dst, 256, 0, bufaddr(v2_metab), 256, 0, n);
    return n;
}

// --- iteration ----------------------------------------------------------------

// The iterators decode into separate halves of v2_itb, so a slot
// iteration inside an account iteration (dump-lines) keeps both.
@span(return, 96) fn v2_itr(i: u64) -> u64 {
    if v2_itb == 0 || i >= 5461 {
        exit(V2_HALT);
    }
    return mpt_sl(v2_itb, 1048576, i * 96, 96);
}

@span(return, PF_AR) fn v2_ita(i: u64) -> u64 {
    if v2_itb == 0 || i >= 2520 {
        exit(V2_HALT);
    }
    return mpt_sl(v2_itb, 1048576, 524288 + i * PF_AR, PF_AR);
}

@span(addr, 20) fn v2_slots_iter(addr: u64) -> u64 {
    v2_it_on = 0;
    if v2_isopen == 0 {
        return 0;
    }
    st_keccak256(addr, 20, bufaddr(v2_it_own));
    v2_it_pos = v2_first(V2Idx.Fs, v2_k8(bufaddr(v2_it_own)));
    v2_it_i = 0;
    v2_it_n = 0;
    v2_it_on = 1;
    v2l_it_slots(bufaddr(v2_it_own));
    return 0;
}

// The next slot of the v2_slots_iter account in hashed order: its raw key
// (zero when the datadir keeps no preimages, for a slot on the pages; a
// delta layer keeps every slot's raw key) and value; 1, or 0 at the end.
// v2_next_hs then names its hashed slot.
@span(kout, 32, vout, 32) fn v2_next(kout: u64, vout: u64) -> u64 {
    if v2l_it_on == 1 {
        return v2l_it_next(kout, vout);
    }
    return v2_next_page(kout, vout);
}

// The hslot of the slot v2_next returned last (with or without slot
// preimages), into out.
@span(out, 32) fn v2_next_hs(out: u64) -> u64 {
    if v2l_it_on == 1 {
        v2_cp32(out, bufaddr(v2l_it_lhs));
        return 0;
    }
    v2_cp32(out, bufaddr(v2_it_hs));
    return 0;
}

// The next slot on the pages alone (its hslot in v2_it_hs).
@span(kout, 32, vout, 32) fn v2_next_page(kout: u64, vout: u64) -> u64 {
    let it = 0;
    while v2_it_on == 1 && it < 4294967296 fuel 4294967296 {
        it = it + 1;
        if v2_it_i < v2_it_n {
            let r = v2_itr(v2_it_i);
            v2_it_i = v2_it_i + 1;
            v2_cp32(bufaddr(v2_it_hs), mpt_sl(r, 96, 0, 32));
            v2_cp32(kout, mpt_sl(r, 96, 64, 32));
            v2_cp32(vout, mpt_sl(r, 96, 32, 32));
            return 1;
        }
        if v2_it_pos == V2X_NONE {
            v2_it_on = 0;
            return 0;
        }
        let e = v2x_at(V2Idx.Fs, v2_it_pos);
        if v2x_k1(e) != v2_k8(bufaddr(v2_it_own)) {
            v2_it_on = 0;
            return 0;
        }
        let pg = v2_pgb(3);
        if v2_pget(v2x_pid(e), v2x_cs(e), PageKind.Fs, pg) == 0 {
            v2_it_on = 0;
            return 0;
        }
        if pf_cmp(mpt_sl(pg, 4096, 16, 32), bufaddr(v2_it_own)) != 1 {
            v2_corrupt(2);
            v2_it_on = 0;
            return 0;
        }
        if v2_itb == 0 {
            exit(V2_HALT);
        }
        let d = pf_fs_decode_r(pg, 4096, mpt_sl(v2_itb, 1048576, 0, 524288), 524288, 96);
        if d == PF_BAD {
            v2_corrupt(2);
            v2_it_on = 0;
            return 0;
        }
        v2_it_n = d;
        v2_it_i = 0;
        v2_it_pos = v2x_next(V2Idx.Fs, v2_it_pos);
    }
    return 0;
}

fn v2_accounts_iter() -> u64 {
    v2_ai_on = 0;
    if v2_isopen == 0 {
        return 0;
    }
    v2_ai_pos = v2x_next(V2Idx.Fa, V2X_NONE);
    v2_ai_i = 0;
    v2_ai_n = 0;
    v2_ai_on = 1;
    v2l_it_accts();
    return 0;
}

// The next account in hashed-address order: its address and its record in
// eng_account's layout; 1, or 0 at the end.
@span(aout, 20, dst, 136) fn v2_next_account(aout: u64, dst: u64) -> u64 {
    if v2l_ai_on == 1 {
        return v2l_ai_next(aout, dst);
    }
    return v2_next_account_page(aout, dst);
}

// The next account on the pages alone (its haddr in v2_ai_hk).
@span(aout, 20, dst, 136) fn v2_next_account_page(aout: u64, dst: u64) -> u64 {
    let it = 0;
    while v2_ai_on == 1 && it < 4294967296 fuel 4294967296 {
        it = it + 1;
        if v2_ai_i < v2_ai_n {
            let ar = v2_ita(v2_ai_i);
            v2_ai_i = v2_ai_i + 1;
            v2_cp32(bufaddr(v2_ai_hk), ar);
            rlp_copy_from(aout, 20, 0, ar, PF_AR, 176, 20);
            v2_ar_out(ar, dst);
            return 1;
        }
        if v2_ai_pos == V2X_NONE {
            v2_ai_on = 0;
            return 0;
        }
        let e = v2x_at(V2Idx.Fa, v2_ai_pos);
        let pg = v2_pgb(3);
        if v2_pget(v2x_pid(e), v2x_cs(e), PageKind.Fa, pg) == 0 {
            v2_ai_on = 0;
            return 0;
        }
        if v2_itb == 0 {
            exit(V2_HALT);
        }
        let d = pf_fa_decode(pg, 4096, mpt_sl(v2_itb, 1048576, 524288, 524288), 524288);
        if d == PF_BAD {
            v2_corrupt(2);
            v2_ai_on = 0;
            return 0;
        }
        v2_ai_n = d;
        v2_ai_i = 0;
        v2_ai_pos = v2x_next(V2Idx.Fa, v2_ai_pos);
    }
    return 0;
}


// --- staging --------------------------------------------------------------------
// account (V2_SAE): 0 addr 20 | 32 haddr | 64 op (1 put, 2 wiped) | 72 nonce
// | 80 balance | 112 code hash | 144 cc | 176 storage root | 208 root set |
// 216 exists after | 224 stored | 232 leaves after (storage) | 240 its
// storage trie was rebuilt from scratch (wiped, or D = 0)
// slot (V2_SSE): 0 owner haddr | 32 hslot | 64 value | 96 raw

const V2_OP_PUT = 1;
const V2_OP_WIPE = 2;

@total fn v2_mix(a: u64, b: u64) -> u64 {
    let h = wmul(a ^ wmul(b, 0x9E3779B97F4A7C15), 0xBF58476D1CE4E5B9);
    return h ^ (h >> 31);
}

fn v2_sam_slot(i: u64) -> u64 {
    if v2_sam == 0 || i >= V2_SAMAP {
        exit(V2_HALT);
    }
    return pf_r32(v2_sam, 2097152, 4 * i);
}

fn v2_sam_set(i: u64, v: u64) -> u64 {
    if v2_sam == 0 || i >= V2_SAMAP {
        exit(V2_HALT);
    }
    return pf_w32(v2_sam, 2097152, 4 * i, v & 0xFFFFFFFF);
}

fn v2_ssm_slot(i: u64) -> u64 {
    if v2_ssm == 0 || i >= V2_SSMAP {
        exit(V2_HALT);
    }
    return pf_r32(v2_ssm, 33554432, 4 * i);
}

fn v2_ssm_set(i: u64, v: u64) -> u64 {
    if v2_ssm == 0 || i >= V2_SSMAP {
        exit(V2_HALT);
    }
    return pf_w32(v2_ssm, 33554432, 4 * i, v & 0xFFFFFFFF);
}

// The staged maps use the first v2_samn / v2_ssmn of their buckets (powers
// of two, doubled as the staging grows past half of them, never shrunk), so
// a block's probes and its abort stay in a few hundred KiB instead of the
// whole 2 MiB and 32 MiB maps.
const V2_SAM0 = 16384;
const V2_SSM0 = 65536;
var v2_samn: u64;
var v2_ssmn: u64;
var v2_sm_grows: u64;             // map doublings (both maps)

@total fn v2_samask() -> u64 {
    let n = v2_samn;
    if n < V2_SAM0 || n > V2_SAMAP {
        n = V2_SAM0;
        v2_samn = n;
    }
    return n - 1;
}

@total fn v2_ssmask() -> u64 {
    let n = v2_ssmn;
    if n < V2_SSM0 || n > V2_SSMAP {
        n = V2_SSM0;
        v2_ssmn = n;
    }
    return n - 1;
}

// Staged account i into the account map (its key absent there).
fn v2_sam_ins(i: u64) -> u64 {
    let m = v2_samask();
    let h = v2_mix(v2_k8(mpt_sl(v2_sap(i), V2_SAE, 32, 32)), 1) & m;
    let it = 0;
    while v2_sam_slot(h) != 0 && it < V2_SAMAP fuel V2_SAMAP {
        h = (h + 1) & m;
        it = it + 1;
    }
    return v2_sam_set(h, i + 1);
}

// Staged slot j into the slot map (its key absent there): its bucket.
fn v2_ssm_ins(j: u64) -> u64 {
    let m = v2_ssmask();
    let r = v2_ssp(j);
    let h = v2_mix(v2_k8(r), v2_k8(mpt_sl(r, V2_SSE, 32, 32))) & m;
    let it = 0;
    while v2_ssm_slot(h) != 0 && it < V2_SSMAP fuel V2_SSMAP {
        h = (h + 1) & m;
        it = it + 1;
    }
    v2_ssm_set(h, j + 1);
    return h;
}

// Room for n staged accounts at most half full: the map doubled (its new
// buckets zeroed and every staged account placed again) while it is not.
fn v2_sam_fit(n: u64) -> u64 {
    let m = v2_samask();
    if wmul(n, 2) <= v2_samn || v2_samn >= V2_SAMAP {
        return 0;
    }
    let k = v2_samn;
    let t = 0;
    while wmul(n, 2) > k && k < V2_SAMAP && t < 64 fuel 64 {
        k = wmul(k, 2);
        t = t + 1;
    }
    v2_samn = k;
    let zi = 0;
    while zi < k && zi < V2_SAMAP fuel V2_SAMAP {
        v2_sam_set(zi, 0);
        zi = zi + 1;
    }
    let i = 0;
    while i < v2_nsa && i < V2_SACAP fuel V2_SACAP {
        v2_sam_ins(i);
        i = i + 1;
    }
    v2_sm_grows = wadd(v2_sm_grows, 1);
    return m;
}

// v2_sam_fit for staged slots.
fn v2_ssm_fit(n: u64) -> u64 {
    let m = v2_ssmask();
    if wmul(n, 2) <= v2_ssmn || v2_ssmn >= V2_SSMAP {
        return 0;
    }
    let k = v2_ssmn;
    let t = 0;
    while wmul(n, 2) > k && k < V2_SSMAP && t < 64 fuel 64 {
        k = wmul(k, 2);
        t = t + 1;
    }
    v2_ssmn = k;
    let zi = 0;
    while zi < k && zi < V2_SSMAP fuel V2_SSMAP {
        v2_ssm_set(zi, 0);
        zi = zi + 1;
    }
    let j = 0;
    while j < v2_nss && j < V2_SSCAP fuel V2_SSCAP {
        v2_ssm_ins(j);
        j = j + 1;
    }
    v2_sm_grows = wadd(v2_sm_grows, 1);
    return m;
}

fn v2_dead(i: u64) -> u64 {
    if v2_ssd == 0 || i >= V2_SSCAP {
        exit(V2_HALT);
    }
    return load8(v2_ssd + i);
}

fn v2_dead_set(i: u64, v: u64) -> u64 {
    if v2_ssd == 0 || i >= V2_SSCAP {
        exit(V2_HALT);
    }
    store8(v2_ssd + i, v);
    return 0;
}

// The staged account of haddr hk, or V2_NONE.
@span(hk, 32) fn v2_sa_find(hk: u64) -> u64 {
    let m = v2_samask();
    let h = v2_mix(v2_k8(hk), 1) & m;
    let it = 0;
    while it < V2_SAMAP fuel V2_SAMAP {
        let v = v2_sam_slot(h);
        if v == 0 {
            return V2_NONE;
        }
        if v2_eq32(mpt_sl(v2_sap(v - 1), V2_SAE, 32, 32), hk) == 1 {
            return v - 1;
        }
        h = (h + 1) & m;
        it = it + 1;
    }
    return V2_NONE;
}

// The staged account of addr, made (op 0) when absent; V2_NONE when the
// staging is full.
@span(addr, 20) fn v2_sa_get(addr: u64) -> u64 {
    let hk = bufaddr(v2_key2);
    st_keccak256(addr, 20, hk);
    return v2_sa_get_h(addr, hk);
}

// v2_sa_get with the hashed address hk = keccak(addr) given (the node's
// records hold it).
@span(addr, 20, hk, 32) fn v2_sa_get_h(addr: u64, hk: u64) -> u64 {
    let i = v2_sa_find(hk);
    if i != V2_NONE {
        return i;
    }
    if v2_nsa >= V2_SACAP {
        return V2_NONE;
    }
    v2_sam_fit(v2_nsa + 1);
    i = v2_nsa;
    let a = v2_sap(i);
    pf_zero(a, V2_SAE);
    rlp_copy_from(a, V2_SAE, 0, addr, 20, 0, 20);
    v2_cp32(mpt_sl(a, V2_SAE, 32, 32), hk);
    v2_nsa = v2_nsa + 1;
    v2_sam_ins(i);
    return i;
}

@span(addr, 20, bal, 32, ch, 32, cc, 32) fn v2_put_account(addr: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    st_keccak256(addr, 20, bufaddr(v2_key2));
    return v2_put_account_h(addr, bufaddr(v2_key2), nonce, bal, ch, cc);
}

// v2_put_account with hk = keccak(addr) given.
@span(addr, 20, hk, 32, bal, 32, ch, 32, cc, 32) fn v2_put_account_h(addr: u64, hk: u64, nonce: Nonce, bal: u64, ch: u64, cc: u64) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    let i = v2_sa_get_h(addr, hk);
    if i == V2_NONE {
        return 9;
    }
    let a = v2_sap(i);
    pf_w64(a, V2_SAE, 64, pf_r64(a, V2_SAE, 64) | V2_OP_PUT);
    pf_w64(a, V2_SAE, 72, nonce);
    rlp_copy_from(a, V2_SAE, 80, bal, 32, 0, 32);
    rlp_copy_from(a, V2_SAE, 112, ch, 32, 0, 32);
    rlp_copy_from(a, V2_SAE, 144, cc, 32, 0, 32);
    v2_stage_ver = wadd(v2_stage_ver, 1);
    return 0;
}

// The account and all its storage deleted (a later put in the same batch
// makes it anew, with only the slots put after this).
@span(addr, 20) fn v2_del_account(addr: u64) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    st_keccak256(addr, 20, bufaddr(v2_key2));
    return v2_del_account_h(addr, bufaddr(v2_key2));
}

// v2_del_account with hk = keccak(addr) given.
@span(addr, 20, hk, 32) fn v2_del_account_h(addr: u64, hk: u64) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    let i = v2_sa_get_h(addr, hk);
    if i == V2_NONE {
        return 9;
    }
    let a = v2_sap(i);
    pf_w64(a, V2_SAE, 64, V2_OP_WIPE);
    let ak = mpt_sl(a, V2_SAE, 32, 32);
    let j = 0;
    while j < v2_nss && j < V2_SSCAP fuel V2_SSCAP {
        if v2_eq32(v2_ssp(j), ak) == 1 {
            v2_dead_set(j, 1);
        }
        j = j + 1;
    }
    v2_stage_ver = wadd(v2_stage_ver, 1);
    return 0;
}

@span(addr, 20, slot, 32, val, 32) fn v2_put_slot(addr: u64, slot: u64, val: u64) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    let ai = v2_sa_get(addr);
    if ai == V2_NONE {
        return 9;
    }
    st_keccak256(slot, 32, bufaddr(v2_key));
    return v2_put_slot_h(ai, bufaddr(v2_key), slot, val);
}

// v2_put_slot with hk = keccak(addr) and hs = keccak(slot) given (the
// node's records hold both).
@span(addr, 20, hk, 32, slot, 32, hs, 32, val, 32) fn v2_put_slot_hh(addr: u64, hk: u64, slot: u64, hs: u64, val: u64) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    let ai = v2_sa_get_h(addr, hk);
    if ai == V2_NONE {
        return 9;
    }
    return v2_put_slot_h(ai, hs, slot, val);
}

// Slot hs (hashed; raw key slot, zero without preimages) of staged account
// ai set to val (the WAL's replay and the merger stage hashed keys).
@span(hs, 32, slot, 32, val, 32) fn v2_put_slot_h(ai: u64, hs: u64, slot: u64, val: u64) -> u64 {
    let hk = mpt_sl(v2_sap(ai), V2_SAE, 32, 32);
    let m = v2_ssmask();
    let h = v2_mix(v2_k8(hk), v2_k8(hs)) & m;
    let it = 0;
    while it < V2_SSMAP fuel V2_SSMAP {
        let v = v2_ssm_slot(h);
        if v == 0 {
            break;
        }
        let r = v2_ssp(v - 1);
        if v2_eq32(r, hk) == 1 && v2_eq32(mpt_sl(r, V2_SSE, 32, 32), hs) == 1 {
            rlp_copy_from(r, V2_SSE, 64, val, 32, 0, 32);
            rlp_copy_from(r, V2_SSE, 96, slot, 32, 0, 32);
            v2_dead_set(v - 1, 0);
            v2_stage_ver = wadd(v2_stage_ver, 1);
            return 0;
        }
        h = (h + 1) & m;
        it = it + 1;
    }
    if v2_nss >= V2_SSCAP {
        return 9;
    }
    let n = v2_nss;
    let r2 = v2_ssp(n);
    v2_cp32(r2, hk);
    v2_cp32(mpt_sl(r2, V2_SSE, 32, 32), hs);
    rlp_copy_from(r2, V2_SSE, 64, val, 32, 0, 32);
    rlp_copy_from(r2, V2_SSE, 96, slot, 32, 0, 32);
    v2_dead_set(n, 0);
    if v2_ssm_fit(n + 1) != 0 {
        // the map doubled (every staged slot placed again): this one's
        // bucket anew
        v2_nss = n + 1;
        v2_ssm_ins(n);
    } else {
        v2_nss = n + 1;
        v2_ssm_set(h, n + 1);
    }
    v2_stage_ver = wadd(v2_stage_ver, 1);
    return 0;
}

@span(hash, 32, p, len) fn v2_put_code(hash: CodeHash, p: u64, len: Len) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    if v2_code_find(hash) != V2_NONE {
        return 0;
    }
    if v2_ncs >= V2_CSCAP || v2_cbn > V2_CBUF || len > V2_CBUF - v2_cbn || v2_cbuf == 0 {
        return 9;
    }
    let c = v2_csp(v2_ncs);
    v2_cp32(c, hash);
    pf_w64(c, 48, 32, v2_cbn);
    pf_w64(c, 48, 40, len);
    rlp_copy_from(v2_cbuf, V2_CBUF, v2_cbn, p, len, 0, len);
    let nb = v2_cbn + len;
    if nb > V2_CBUF {
        return 9;
    }
    v2_cbn = nb;
    v2_ncs = v2_ncs + 1;
    v2_stage_ver = wadd(v2_stage_ver, 1);
    return 0;
}

@span(p, n) fn v2_set_meta(p: u64, n: u64) -> u64 {
    if n > 256 {
        return 9;
    }
    rlp_copy_from(bufaddr(v2_metab), 256, 0, p, n, 0, n);
    v2_metan = n;
    v2_stage_ver = wadd(v2_stage_ver, 1);
    return 0;
}

// Every staged write dropped (the pending root's summaries back).
fn v2_abort() -> u64 {
    v2_undo();
    v2_undo_on = 0;
    v2_pending = 0;
    // a map at most 8 times its entries is zeroed whole (sequential stores),
    // a sparser one entry by entry (each entry's cluster from its bucket)
    let ma = v2_samask();
    if wmul(v2_nsa, 8) >= v2_samn {
        let zi = 0;
        while zi < v2_samn && zi < V2_SAMAP fuel V2_SAMAP {
            v2_sam_set(zi, 0);
            zi = zi + 1;
        }
    } else {
        let i = 0;
        while i < v2_nsa && i < V2_SACAP fuel V2_SACAP {
            let a = v2_sap(i);
            let h = v2_mix(v2_k8(mpt_sl(a, V2_SAE, 32, 32)), 1) & ma;
            let it = 0;
            while v2_sam_slot(h) != 0 && it < V2_SAMAP fuel V2_SAMAP {
                v2_sam_set(h, 0);
                h = (h + 1) & ma;
                it = it + 1;
            }
            i = i + 1;
        }
    }
    let ms = v2_ssmask();
    if wmul(v2_nss, 8) >= v2_ssmn {
        let zi = 0;
        while zi < v2_ssmn && zi < V2_SSMAP fuel V2_SSMAP {
            v2_ssm_set(zi, 0);
            zi = zi + 1;
        }
    } else {
        let j = 0;
        while j < v2_nss && j < V2_SSCAP fuel V2_SSCAP {
            let r = v2_ssp(j);
            let h2 = v2_mix(v2_k8(r), v2_k8(mpt_sl(r, V2_SSE, 32, 32))) & ms;
            let it2 = 0;
            while v2_ssm_slot(h2) != 0 && it2 < V2_SSMAP fuel V2_SSMAP {
                v2_ssm_set(h2, 0);
                h2 = (h2 + 1) & ms;
                it2 = it2 + 1;
            }
            j = j + 1;
        }
    }
    v2_nsa = 0;
    v2_nss = 0;
    v2_ncs = 0;
    v2_cbn = 0;
    v2_stage_ver = wadd(v2_stage_ver, 1);
    return 0;
}

// --- sorting ------------------------------------------------------------------

// 0 if id a's key < id b's, 1 if equal, 2 if greater: kind 0 staged slots
// (owner, hslot), kind 1 staged accounts (haddr).
fn v2_cmp_id(kind: u64, a: u64, b: u64) -> u64 {
    if kind == 0 {
        let ra = v2_ssp(a);
        let rb = v2_ssp(b);
        let c = pf_cmp(ra, rb);
        if c != 1 {
            return c;
        }
        return pf_cmp(mpt_sl(ra, V2_SSE, 32, 32), mpt_sl(rb, V2_SSE, 32, 32));
    }
    return pf_cmp(mpt_sl(v2_sap(a), V2_SAE, 32, 32), mpt_sl(v2_sap(b), V2_SAE, 32, 32));
}

// Sort the n ids at so[base..base + n) by key (bottom-up merge sort through
// so2[base..)).
fn v2_sort(kind: u64, base: u64, n: u64) -> u64 {
    let w = 1;
    let src = 0;
    let it = 0;
    while w < n && it < 64 fuel 64 {
        it = it + 1;
    let lo = 0;
        let it2 = 0;
        while lo < n && it2 < 8388608 fuel 8388608 {
            it2 = it2 + 1;
            let mid = wadd(lo, w);
            if mid > n {
                mid = n;
            }
            let hi = wadd(mid, w);
            if hi > n {
                hi = n;
            }
            let i = lo;
            let j = mid;
            let k = lo;
            while k < hi && k < 8388608 fuel 8388608 {
                let take = 0;
                if i < mid && j < hi {
                    if v2_cmp_id(kind, v2_u32(src, wadd(base, j)), v2_u32(src, wadd(base, i))) == 0 {
                        take = 1;
                    }
                } else if j < hi {
                    take = 1;
                }
                if take == 1 {
                    v2_u32w(1 - src, wadd(base, k), v2_u32(src, wadd(base, j)));
                    j = wadd(j, 1);
                } else {
                    v2_u32w(1 - src, wadd(base, k), v2_u32(src, wadd(base, i)));
                    i = wadd(i, 1);
                }
                k = k + 1;
            }
            lo = hi;
        }
        src = 1 - src;
        w = wmul(w, 2);
    }
    if src == 1 {
        let k2 = 0;
        while k2 < n && k2 < 8388608 fuel 8388608 {
            v2_u32w(0, base + k2, v2_u32(1, base + k2));
            k2 = k2 + 1;
        }
    }
    return 0;
}

// --- the staged sort by radix ---
// The keys are hashes: a stable LSD radix sort (8 passes of 8 bits, a pass
// skipped when every key has the same digit) on a 64-bit prefix of each
// id's key (slots: the owner's first 4 bytes, then the slot's; accounts:
// the first 8 bytes), then the runs of equal prefixes put in full order by
// v2_cmp_id (insertion). The same order as v2_sort's, in O(n) for random
// keys. Small counts go to v2_sort.

const V2_RKB = 33554432;          // V2_SSCAP u64 prefixes
var v2_rk0: u64;
var v2_rk1: u64;
var v2_rcnt: [u64; 256];
var v2_rsorts: u64;

@span(return, 8) fn v2_rkp(a: u64, i: u64) -> u64 {
    if i >= V2_SSCAP {
        exit(V2_HALT);
    }
    if a == 0 {
        if v2_rk0 == 0 {
            exit(V2_HALT);
        }
        return mpt_sl(v2_rk0, V2_RKB, 8 * i, 8);
    }
    if v2_rk1 == 0 {
        exit(V2_HALT);
    }
    return mpt_sl(v2_rk1, V2_RKB, 8 * i, 8);
}

// The 64-bit prefix of id's key (kind 0 a staged slot, 1 an account).
fn v2_rkey(kind: u64, id: u64) -> u64 {
    if kind == 0 {
        let r = v2_ssp(id);
        return (v2_k8(r) & 0xFFFFFFFF00000000) | (v2_k8(mpt_sl(r, V2_SSE, 32, 8)) >> 32);
    }
    return v2_k8(mpt_sl(v2_sap(id), V2_SAE, 32, 8));
}

// Sort the n ids at so[base..base + n) by key, as v2_sort (so2 and the
// prefix arrays as scratch).
fn v2_rsort(kind: u64, base: u64, n: u64) -> u64 {
    if n < 64 || n > V2_SSCAP {
        return v2_sort(kind, base, n);
    }
    if v2_rk0 == 0 || v2_rk1 == 0 {
        return v2_sort(kind, base, n);
    }
    v2_rsorts = wadd(v2_rsorts, 1);
    let i = 0;
    while i < n && i < V2_SSCAP fuel V2_SSCAP {
        store64(v2_rkp(0, i), v2_rkey(kind, v2_u32(0, wadd(base, i))));
        i = i + 1;
    }
    let src = 0;
    let pass = 0;
    while pass < 8 fuel 8 {
        let sh = 8 * pass;
        let d = 0;
        while d < 256 fuel 256 {
            v2_rcnt[d] = 0;
            d = d + 1;
        }
        let q = 0;
        while q < n && q < V2_SSCAP fuel V2_SSCAP {
            let dg = (load64(v2_rkp(src, q)) >> sh) & 255;
            v2_rcnt[dg] = wadd(v2_rcnt[dg], 1);
            q = q + 1;
        }
        let one = 0;
        let pos = 0;
        let d2 = 0;
        while d2 < 256 fuel 256 {
            let t = v2_rcnt[d2];
            if t == n {
                one = 1;
            }
            v2_rcnt[d2] = pos;
            pos = wadd(pos, t);
            d2 = d2 + 1;
        }
        if one == 0 {
            let dst = 1;
            if src == 1 {
                dst = 0;
            }
            let q2 = 0;
            while q2 < n && q2 < V2_SSCAP fuel V2_SSCAP {
                let k = load64(v2_rkp(src, q2));
                let dg2 = (k >> sh) & 255;
                let p = v2_rcnt[dg2];
                v2_rcnt[dg2] = wadd(p, 1);
                store64(v2_rkp(dst, p), k);
                v2_u32w(dst, wadd(base, p), v2_u32(src, wadd(base, q2)));
                q2 = q2 + 1;
            }
            src = dst;
        }
        pass = pass + 1;
    }
    if src == 1 {
        let c = 0;
        while c < n && c < V2_SSCAP fuel V2_SSCAP {
            store64(v2_rkp(0, c), load64(v2_rkp(1, c)));
            v2_u32w(0, wadd(base, c), v2_u32(1, wadd(base, c)));
            c = c + 1;
        }
    }
    // equal prefixes: full order inside each run
    let rs = 0;
    let runs = 0;
    while rs < n && rs < V2_SSCAP && runs < V2_SSCAP fuel V2_SSCAP {
        runs = runs + 1;
        let ks = load64(v2_rkp(0, rs));
        let re = wadd(rs, 1);
        let it = 0;
        while re < n && re < V2_SSCAP && it < V2_SSCAP fuel V2_SSCAP {
            if load64(v2_rkp(0, re)) != ks {
                break;
            }
            re = re + 1;
            it = it + 1;
        }
        let a = wadd(rs, 1);
        while a < re && a < V2_SSCAP fuel V2_SSCAP {
            let x = v2_u32(0, wadd(base, a));
            let b = a;
            let it2 = 0;
            while b > rs && it2 < V2_SSCAP fuel V2_SSCAP {
                let y = v2_u32(0, wadd(base, wsub(b, 1)));
                if v2_cmp_id(kind, x, y) != 0 {
                    break;
                }
                v2_u32w(0, wadd(base, b), y);
                b = wsub(b, 1);
                it2 = it2 + 1;
            }
            v2_u32w(0, wadd(base, b), x);
            a = a + 1;
        }
        rs = re;
    }
    return 0;
}

// The live staged slots sorted (v2_so[0..v2_nso)) and the staged accounts
// (v2_so[V2_SSCAP..V2_SSCAP + v2_nsa)).
fn v2_sort_staged() -> u64 {
    let n = 0;
    let i = 0;
    while i < v2_nss && i < V2_SSCAP fuel V2_SSCAP {
        if v2_dead(i) == 0 {
            v2_u32w(0, n, i);
            n = wadd(n, 1);
        }
        i = i + 1;
    }
    if n > V2_SSCAP {
        return v2_halt(V2_HALT);
    }
    v2_nso = n;
    v2_rsort(0, 0, n);
    let j = 0;
    while j < v2_nsa && j < V2_SACAP fuel V2_SACAP {
        v2_u32w(0, V2_SSCAP + j, j);
        j = j + 1;
    }
    v2_rsort(1, V2_SSCAP, v2_nsa);
    return 0;
}

// --- staged leaves --------------------------------------------------------------

// Sorted staged slots [i, j) as leaves in array 2 (vlen 0: a delete; skip0
// drops deletes): their count.
fn v2_slots_lr(i: u64, j: u64, skip0: u64) -> u64 {
    let n = 0;
    let s = i;
    while s < j && s < V2_SSCAP fuel V2_SSCAP {
        let r = v2_ssp(v2_u32(0, s));
        let v = mpt_sl(r, V2_SSE, 64, 32);
        if v2_z32(v) == 0 || skip0 == 0 {
            if n >= V2_LRCAP {
                return v2_halt(V2_HALT + 11);
            }
            let lr = v2_lrp(2, n);
            v2_cp32(lr, mpt_sl(r, V2_SSE, 32, 32));
            if v2_z32(v) == 1 {
                pf_w64(lr, V2_LR, 32, 0);
            } else {
                let vl = rlp_put_uint_be_s(lr, V2_LR, 40, v, 32);
                pf_w64(lr, V2_LR, 32, vl);
            }
            n = n + 1;
        }
        s = s + 1;
    }
    return n;
}

// Staged account a as a PF_AR record at ar (its fields, storage root and
// address; fl as v2 stores them).
@span(a, V2_SAE, ar, PF_AR) fn v2_sa_ar(a: u64, ar: u64) -> u64 {
    pf_zero(ar, PF_AR);
    rlp_copy_from(ar, PF_AR, 0, a, V2_SAE, 32, 32);
    pf_w64(ar, PF_AR, 32, pf_r64(a, V2_SAE, 72));
    rlp_copy_from(ar, PF_AR, 40, a, V2_SAE, 80, 32);
    let fl = 8;
    if v2_eq32(mpt_sl(a, V2_SAE, 112, 32), bufaddr(v2_kempty)) == 0 {
        fl = fl | 1;
        rlp_copy_from(ar, PF_AR, 80, a, V2_SAE, 112, 32);
    }
    if v2_eq32(mpt_sl(a, V2_SAE, 176, 32), bufaddr(v2_eroot)) == 0 {
        fl = fl | 2;
        rlp_copy_from(ar, PF_AR, 112, a, V2_SAE, 176, 32);
    }
    if v2_z32(mpt_sl(a, V2_SAE, 144, 32)) == 0 {
        fl = fl | 4;
        rlp_copy_from(ar, PF_AR, 144, a, V2_SAE, 144, 32);
    }
    store8(ar + 72, fl);
    rlp_copy_from(ar, PF_AR, 176, a, V2_SAE, 0, 20);
    return 0;
}

// Sorted staged accounts [i, j) (positions in the account order) whose leaf
// changes, as leaves in array 2: their count.
fn v2_accts_lr(i: u64, j: u64) -> u64 {
    let n = 0;
    let s = i;
    while s < j && s < V2_SACAP fuel V2_SACAP {
        let a = v2_sap(v2_u32(0, V2_SSCAP + s));
        if v2_sa_dirty(a) == 1 {
            if n >= V2_LRCAP {
                return v2_halt(V2_HALT + 11);
            }
            let lr = v2_lrp(2, n);
            v2_cp32(lr, mpt_sl(a, V2_SAE, 32, 32));
            if pf_r64(a, V2_SAE, 216) == 1 {
                let ar = mpt_sl(bufaddr(v2_rec), 256, 0, PF_AR);
                v2_sa_ar(a, ar);
                v2_ar_lr(ar, lr);
            } else {
                pf_w64(lr, V2_LR, 32, 0);
            }
            n = n + 1;
        }
        s = s + 1;
    }
    return n;
}

// 1 when staged account a changes the account trie: a put, a wipe, or a
// new storage root.
@span(a, V2_SAE) fn v2_sa_dirty(a: u64) -> u64 {
    if pf_r64(a, V2_SAE, 64) != 0 || pf_r64(a, V2_SAE, 208) == 1 {
        return 1;
    }
    return 0;
}

// Leaves A (array 0, na) with staged leaves C (array 2, nc; vlen 0
// deletes) into B (array 1): its count.
fn v2_merge(na: u64, nc: u64) -> u64 {
    let i = 0;
    let j = 0;
    let k = 0;
    let it = 0;
    while (i < na || j < nc) && it < 8388608 fuel 8388608 {
        it = it + 1;
        let c = 0;
        if j >= nc {
            c = 0;
        } else if i >= na {
            c = 2;
        } else {
            c = pf_cmp(v2_lrp(0, i), v2_lrp(2, j));
        }
        if c == 0 {
            if k >= V2_LRCAP {
                return v2_halt(V2_HALT + 11);
            }
            rlp_copy_from(v2_lrp(1, k), V2_LR, 0, v2_lrp(0, i), V2_LR, 0, V2_LR);
            k = k + 1;
            i = wadd(i, 1);
        } else {
            let cl = v2_lrp(2, j);
            if pf_r64(cl, V2_LR, 32) == 0 && v2_canary == 2 && c == 1 {
                rlp_copy_from(v2_lrp(1, k), V2_LR, 0, v2_lrp(0, i), V2_LR, 0, V2_LR);
                k = wadd(k, 1);
            }
            if pf_r64(cl, V2_LR, 32) != 0 {
                if k >= V2_LRCAP {
                    return v2_halt(V2_HALT + 11);
                }
                rlp_copy_from(v2_lrp(1, k), V2_LR, 0, cl, V2_LR, 0, V2_LR);
                k = k + 1;
            }
            j = wadd(j, 1);
            if c == 1 {
                i = wadd(i, 1);
            }
        }
    }
    return k;
}

// --- roots --------------------------------------------------------------------

// Leaf array 1's first n leaves as a whole trie: its root to out (a scratch
// summary; a LEAF's value in the scratch value slot 0).
@span(out, 32) fn v2_whole_root(a: u64, n: u64, out: u64) -> u64 {
    let bs = v2_bs(65);
    if n == 1 {
        // value slot 0 is the scratch slot (never allocated)
        let l0 = v2_lrp(a, 0);
        let vl = v2_lr_vl(l0);
        pf_zero(bs, V2_SE);
        let vp = v2_vp(0);
        pf_w64(vp, V2_VE, 0, vl);
        rlp_copy_from(vp, V2_VE, 8, l0, V2_LR, 40, vl);
        v2_cp32(mpt_sl(bs, V2_SE, 32, 32), l0);
        store8(bs + 64, V2Kind.Leaf);
        store8(bs + 65, 64);
        store8(bs + 66, 1);
        pf_w32(bs, V2_SE, 68, 1);
        return v2_sroot(bs, out);
    }
    v2_build(66, a, 0, n, 0, bs);
    return v2_sroot(bs, out);
}

// The dirty buckets of the open trie update (bucket ids, ascending).

fn v2_db_set(i: u64, b: u64) -> u64 {
    if v2_dbk == 0 || i >= 4194304 {
        exit(V2_HALT);
    }
    return pf_w32(v2_dbk, 16777216, 4 * i, b & 0xFFFFFFFF);
}

fn v2_db_get(i: u64) -> u64 {
    if v2_dbk == 0 || i >= 4194304 {
        exit(V2_HALT);
    }
    return pf_r32(v2_dbk, 16777216, 4 * i);
}

// The key of sorted staged item s of kind (0 slots: its hslot, 1 accounts:
// its haddr).
@span(return, 32) fn v2_skey(kind: u64, s: u64) -> u64 {
    if kind == 0 {
        return mpt_sl(v2_ssp(v2_u32(0, s)), V2_SSE, 32, 32);
    }
    return mpt_sl(v2_sap(v2_u32(0, wadd(V2_SSCAP, s))), V2_SAE, 32, 32);
}

// The bucket of sorted staged item s of kind at shift sh.
fn v2_bkt(kind: u64, s: u64, sh: u64) -> u64 {
    if sh > 63 {
        return v2_halt(V2_HALT);
    }
    let k = v2_skey(kind, s);
    return v2_k8(k) >> sh;
}

// The first 8 bytes of sorted staged item s's key.
fn v2_sk8(kind: u64, s: u64) -> u64 {
    let k = v2_skey(kind, s);
    return v2_k8(k);
}

// Trie t (D >= 1) updated with the sorted staged items [i, j) of kind: every
// dirty bucket rebuilt from its leaves, the summaries above recomputed.
// Its root to out.
@span(owner, 32, out, 32) fn v2_trie_update(t: u64, kind: u64, owner: u64, i: u64, j: u64, out: u64) -> u64 {
    let d = v2_tr_d(v2_trp(t));
    if d == 0 || d > V2_DMAX {
        return v2_halt(V2_HALT);
    }
    let sh = 64 - 4 * d;
    let x = V2Idx.Fs;
    if kind == 1 {
        x = V2Idx.Fa;
    }
    let nd = 0;
    let s = i;
    let it = 0;
    while s < j && it < V2_SSCAP fuel V2_SSCAP {
        it = it + 1;
        let ks = v2_skey(kind, s);
        let b = v2_k8(ks) >> sh;
        let e = wadd(s, 1);
        let it3 = 0;
        while e < j && v2_bkt(kind, e, sh) == b && it3 < V2_SSCAP fuel V2_SSCAP {
            e = e + 1;
            it3 = it3 + 1;
        }
        // a given-roots merge takes r3's record of the bucket (store/v2_root.tl
        // v2f_get), or rebuilds it and checks the record (v2f_chk)
        let fe = v2f_get(t, d, b);
        let smp = 0;
        if fe != V2_NONE && v2f_chk == 0 {
            smp = v2f_samp(t, b);
        }
        if fe != V2_NONE && v2f_chk == 0 && smp == 0 {
            v2f_install(t, d, b, fe);
        } else {
            if smp == 1 {
                v2f_nsamp = wadd(v2f_nsamp, 1);
            }
            let na = v2_read_leaves(x, owner, v2_lo8(b, d), v2_hi8(b, d), 0);
            let nc = 0;
            if kind == 0 {
                nc = v2_slots_lr(s, e, 0);
            } else {
                nc = v2_accts_lr(s, e);
            }
            let nb = v2_merge(na, nc);
            let bs = v2_bs(0);
            v2_build(66, 1, 0, nb, d, bs);
            if fe != V2_NONE {
                v2f_check(fe, bs);
                if v2_s_kind(bs) == V2Kind.Leaf {
                    v2f_checkv(fe, v2_vp(pf_r64(bs, V2_SE, 72)));
                }
            }
            v2_lv_put(t, d, b, bs);
        }
        v2_db_set(nd, b);
        nd = nd + 1;
        s = e;
    }
    let k = d;
    let it4 = 0;
    while k > 0 && it4 < 7 fuel 7 {
        it4 = it4 + 1;
        k = k - 1;
        let q = 0;
        let last = V2_NONE;
        let sh2 = wmul(4, wsub(d, k));
        if sh2 > 63 {
            return v2_halt(V2_HALT);
        }
        while q < nd && q < 4194304 fuel 4194304 {
            let p = v2_db_get(q) >> sh2;
            if p != last {
                v2_fix(t, k, p);
                last = p;
            }
            q = q + 1;
        }
    }
    return v2_sroot(v2_sp(t, 0, 0), out);
}

// The storage root of owner (its staged slots [i, j) sorted, wiped when
// the batch deleted the account) to out; its leaf count, and whether it was
// built whole (no trie: a promotion candidate), into staged account a.
@span(owner, 32, out, 32, a, V2_SAE) fn v2_owner_root(owner: u64, wiped: u64, i: u64, j: u64, out: u64, a: u64) -> u64 {
    if wiped == 0 {
        let t = v2_trie_find(owner);
        if t != V2_NONE {
            v2_trie_update(t, 0, owner, i, j, out);
            pf_w64(a, V2_SAE, 232, v2_s_cnt(v2_sp(t, 0, 0)));
            pf_w64(a, V2_SAE, 240, 0);
            return 0;
        }
    }
    let n = 0;
    if wiped == 1 {
        let nc = v2_slots_lr(i, j, 1);
        // array 2 is sorted with no deletes: copy to array 1
        let q = 0;
        while q < nc && q < V2_LRCAP fuel V2_LRCAP {
            rlp_copy_from(v2_lrp(1, q), V2_LR, 0, v2_lrp(2, q), V2_LR, 0, V2_LR);
            q = q + 1;
        }
        n = nc;
    } else {
        let na = v2_read_leaves(V2Idx.Fs, owner, 0, 18446744073709551615, 0);
        let nc2 = v2_slots_lr(i, j, 0);
        n = v2_merge(na, nc2);
    }
    if n == 0 {
        v2_cp32(out, bufaddr(v2_eroot));
    } else {
        v2_whole_root(1, n, out);
    }
    pf_w64(a, V2_SAE, 232, n);
    pf_w64(a, V2_SAE, 240, 1);
    return 0;
}

var v2_acct_n: u64;               // the account trie's leaves (D = 0)

// The bulk table (store/v2_import.tl): owners whose slots an import wrote
// as pages, with their storage roots, sorted by haddr (entries haddr 32 |
// root 32 | leaves u64 | 0 u64). v2_root_pending takes a new account's
// storage root from it when the batch stages no slot for it; the commit
// empties it.
const V2_BKCAP = 1048576;
const V2_BKE = 80;
const V2_BKB = 83886080;
var v2_bkt_p: u64;
@range(1048577) var v2_nbkt: u64;

@span(return, V2_BKE) fn v2_bktp(i: u64) -> u64 {
    if v2_bkt_p == 0 || i >= V2_BKCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_bkt_p, V2_BKB, i * V2_BKE, V2_BKE);
}

// Owner hk's storage root (and leaf count n) into the bulk table, in haddr
// order: 0, or 9 when it is full or out of order.
@span(hk, 32, root, 32) fn v2_bulk_add(hk: u64, root: StorageRoot, n: u64) -> u64 {
    if v2_bkt_p == 0 {
        v2_bkt_p = mpt_block(V2_BKB, 1);
    }
    if v2_nbkt >= V2_BKCAP {
        return 9;
    }
    if v2_nbkt > 0 && pf_cmp(v2_bktp(v2_nbkt - 1), hk) != 0 {
        return 9;
    }
    let e = v2_bktp(v2_nbkt);
    v2_cp32(e, hk);
    v2_cp32(mpt_sl(e, V2_BKE, 32, 32), root);
    pf_w64(e, V2_BKE, 64, n);
    v2_nbkt = v2_nbkt + 1;
    return 0;
}

// The bulk table's entry of owner hk, or V2_NONE.
@span(hk, 32) fn v2_bulk_find(hk: u64) -> u64 {
    let lo = 0;
    let hi = v2_nbkt;
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        let c = pf_cmp(v2_bktp(mid), hk);
        if c == 1 {
            return mid;
        }
        if c == 0 {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    return V2_NONE;
}

// The state root with the staged writes, to out: 0, 8 (slots for an
// account that does not exist after the batch) or 12.
@span(out, 32) fn v2_root_pending(out: u64) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    v2_undo();
    v2_undo_on = 1;
    v2_pending = 0;
    v2_sort_staged();
    // every staged account: what it was, what it becomes
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let a = v2_sap(q);
        let hk = mpt_sl(a, V2_SAE, 32, 32);
        let op = pf_r64(a, V2_SAE, 64);
        let st = v2_acct_rec(hk);
        pf_w64(a, V2_SAE, 224, st);
        pf_w64(a, V2_SAE, 208, 0);
        if st == 1 && (op & V2_OP_PUT) == 0 && (op & V2_OP_WIPE) == 0 {
            // unchanged fields: the stored ones
            let o = mpt_sl(bufaddr(v2_tmp), 1024, 0, 136);
            v2_ar_out(mpt_sl(bufaddr(v2_rec), 256, 0, PF_AR), o);
            pf_w64(a, V2_SAE, 72, load64(o));
            rlp_copy_from(a, V2_SAE, 80, o, 136, 8, 32);
            rlp_copy_from(a, V2_SAE, 112, o, 136, 40, 32);
            rlp_copy_from(a, V2_SAE, 144, o, 136, 104, 32);
        }
        // the storage root unless its slots change below
        if st == 1 && (op & V2_OP_WIPE) == 0 {
            rlp_copy_from(a, V2_SAE, 176, bufaddr(v2_rec), 256, 112, 32);
            if (load8(bufaddr(v2_rec) + 72) & 2) == 0 {
                v2_cp32(mpt_sl(a, V2_SAE, 176, 32), bufaddr(v2_eroot));
            }
        } else {
            v2_cp32(mpt_sl(a, V2_SAE, 176, 32), bufaddr(v2_eroot));
            if st == 0 && (op & V2_OP_WIPE) == 0 && v2_nbkt > 0 {
                let bi = v2_bulk_find(hk);
                if bi != V2_NONE {
                    v2_cp32(mpt_sl(a, V2_SAE, 176, 32), mpt_sl(v2_bktp(bi), V2_BKE, 32, 32));
                }
            }
        }
        let ex = 0;
        if (op & V2_OP_PUT) != 0 || ((op & V2_OP_WIPE) == 0 && st == 1) {
            ex = 1;
        }
        pf_w64(a, V2_SAE, 216, ex);
        if (op & V2_OP_WIPE) != 0 {
            pf_w64(a, V2_SAE, 208, 1);
            pf_w64(a, V2_SAE, 232, 0);
            pf_w64(a, V2_SAE, 240, 1);
        }
        q = q + 1;
    }
    // store/v2_root.tl: every storage root, then the account trie, in
    // batches over the root workers; below, the serial reference
    // (the jobs carry the delta layers' leaves over their pages: v2r_overlay)
    if v2r_on() == 1 {
        let rc = v2r_roots(out);
        if rc != 0 {
            return rc;
        }
        v2_cp32(bufaddr(v2_pend_root), out);
        v2_pending = 1;
        v2_root_ver = v2_stage_ver;
        return 0;
    }
    // storage roots, owner by owner
    let i = 0;
    let it = 0;
    while i < v2_nso && it < V2_SSCAP fuel V2_SSCAP {
        it = it + 1;
        let r = v2_ssp(v2_u32(0, i));
        let j = wadd(i, 1);
        let it2 = 0;
        while j < v2_nso && v2_eq32(v2_ssp(v2_u32(0, j)), r) == 1 && it2 < V2_SSCAP fuel V2_SSCAP {
            j = j + 1;
            it2 = it2 + 1;
        }
        let ai = v2_sa_find(r);
        if ai == V2_NONE {
            return v2_halt(V2_HALT + 12);
        }
        let a2 = v2_sap(ai);
        let wiped = 0;
        if (pf_r64(a2, V2_SAE, 64) & V2_OP_WIPE) != 0 {
            wiped = 1;
        }
        v2_owner_root(mpt_sl(a2, V2_SAE, 32, 32), wiped, i, j, mpt_sl(a2, V2_SAE, 176, 32), a2);
        pf_w64(a2, V2_SAE, 208, 1);
        if pf_r64(a2, V2_SAE, 216) == 0 && v2_eq32(mpt_sl(a2, V2_SAE, 176, 32), bufaddr(v2_eroot)) == 0 {
            return 8;
        }
        i = j;
    }
    // storage roots under r3's bucket records (store/v2_root.tl)
    v2f_sroots();
    // the account trie
    let t0 = v2_trp(0);
    let d = v2_tr_d(t0);
    let zero = bufaddr(v2_key2);
    v2_zero32(zero);
    if d >= 1 {
        v2_trie_update(0, 1, zero, 0, v2_nsa, out);
    } else {
        let na = v2_read_leaves(V2Idx.Fa, zero, 0, 18446744073709551615, 0);
        let nc = v2_accts_lr(0, v2_nsa);
        let nb = v2_merge(na, nc);
        v2_acct_n = nb;
        if nb == 0 {
            v2_cp32(out, bufaddr(v2_eroot));
        } else {
            v2_whole_root(1, nb, out);
        }
    }
    v2_cp32(bufaddr(v2_pend_root), out);
    v2_pending = 1;
    v2_root_ver = v2_stage_ver;
    return 0;
}


// --- commit: data pages ---------------------------------------------------------

const V2_MRCAP = 4194304;
const V2_MRB = 872415232;         // V2_MRCAP * PF_AR

@span(return, 96) fn v2_mrs(i: u64) -> u64 {
    if v2_mr == 0 || i >= V2_MRCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_mr, V2_MRB, i * 96, 96);
}

@span(return, PF_AR) fn v2_mra(i: u64) -> u64 {
    if v2_mr == 0 || i >= V2_MRCAP {
        exit(V2_HALT);
    }
    return mpt_sl(v2_mr, V2_MRB, i * PF_AR, PF_AR);
}

// The n records of v2_mr (96-byte slot records of owner, or PF_AR account
// records) as fresh pages, their index entries appended to the open op.
// Strict fences: a page is never cut between two keys that share their
// first 8 bytes.
@span(owner, 32) fn v2_encode(x: V2Idx, owner: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let k1 = 0;
    let mode = PF_FS_BIS;
    if x == V2Idx.Fs {
        k1 = v2_k8(owner);
        if (v2_flags & 1) != 0 {
            mode = mode | PF_FS_PRE;
        }
    }
    let pg = v2_pgb(1);
    let start = 0;
    let i = 0;
    let it = 0;
    v2_pinit(x, pg, owner, mode);
    while i < n && it < 33554432 fuel 33554432 {
        it = it + 1;
        if v2_padd(x, pg, i) == 1 {
            i = i + 1;
        } else {
            if i == start {
                return v2_halt(V2_HALT + 13);
            }
            // the last fence at or before i
            let cut = i;
            let it2 = 0;
            while cut > start && v2_samek8(x, cut - 1, cut) == 1 && it2 < V2_MRCAP fuel V2_MRCAP {
                cut = cut - 1;
                it2 = it2 + 1;
            }
            if cut == start {
                return v2_halt(V2_HALT + 14);
            }
            if cut < i {
                v2_pinit(x, pg, owner, mode);
                let q = start;
                while q < cut && q < V2_MRCAP fuel V2_MRCAP {
                    if v2_padd(x, pg, q) == 0 {
                        return v2_halt(V2_HALT + 13);
                    }
                    q = q + 1;
                }
            }
            v2_pflush(x, pg, k1, start);
            start = cut;
            i = cut;
            v2_pinit(x, pg, owner, mode);
        }
    }
    if i > start {
        v2_pflush(x, pg, k1, start);
    }
    return 0;
}

@span(pg, 4096, owner, 32) fn v2_pinit(x: V2Idx, pg: u64, owner: u64, mode: u64) -> u64 {
    if x == V2Idx.Fs {
        return pf_fs_init(pg, 4096, owner, mode);
    }
    return pf_fa_init(pg, 4096);
}

@span(pg, 4096) fn v2_padd(x: V2Idx, pg: u64, i: u64) -> u64 {
    if x == V2Idx.Fs {
        let r = v2_mrs(i);
        return pf_fs_addp(pg, 4096, r, mpt_sl(r, 96, 32, 32), mpt_sl(r, 96, 64, 32));
    }
    return pf_fa_add(pg, 4096, v2_mra(i));
}

fn v2_samek8(x: V2Idx, a: u64, b: u64) -> u64 {
    if x == V2Idx.Fs {
        if pf_fence8(v2_mrs(a), v2_mrs(b)) == 0 {
            return 1;
        }
        return 0;
    }
    if pf_fence8(v2_mra(a), v2_mra(b)) == 0 {
        return 1;
    }
    return 0;
}

// Page pg written (its first record is v2_mr[first]): an entry of the open op.
@span(pg, 4096) fn v2_pflush(x: V2Idx, pg: u64, k1: u64, first: u64) -> u64 {
    let k2 = 0;
    if x == V2Idx.Fs {
        k2 = v2_k8(v2_mrs(first));
    } else {
        k2 = v2_k8(v2_mra(first));
    }
    let pid = v2_pnew(pg);
    return v2x_op_ent(k1, k2, pid, pf_r32(pg, 4096, 12));
}

// Decoded records d of a page (v2_dec) merged with sorted staged items
// [s, e) of kind into v2_mr: the count. Slots: a zero value deletes;
// accounts: one that does not exist after the batch is deleted.
fn v2_merge_recs(x: V2Idx, d: u64, s: u64, e: u64) -> u64 {
    let i = 0;
    let j = s;
    let k = 0;
    let it = 0;
    while (i < d || j < e) && it < 8388608 fuel 8388608 {
        it = it + 1;
        if k >= V2_MRCAP {
            return v2_halt(V2_HALT + 11);
        }
        let c = 0;
        if j >= e {
            c = 0;
        } else if i >= d {
            c = 2;
        } else if x == V2Idx.Fs {
            let ka = v2_skey(0, j);
            c = pf_cmp(v2_decr(i), ka);
        } else {
            let kb = v2_skey(1, j);
            c = pf_cmp(v2_deca(i), kb);
        }
        if c == 0 {
            if x == V2Idx.Fs {
                rlp_copy_from(v2_mrs(k), 96, 0, v2_decr(i), 96, 0, 96);
            } else {
                rlp_copy_from(v2_mra(k), PF_AR, 0, v2_deca(i), PF_AR, 0, PF_AR);
            }
            k = k + 1;
            i = wadd(i, 1);
        } else {
            if x == V2Idx.Fs {
                let r = v2_ssp(v2_u32(0, j));
                if v2_z32(mpt_sl(r, V2_SSE, 64, 32)) == 0 {
                    let m = v2_mrs(k);
                    rlp_copy_from(m, 96, 0, r, V2_SSE, 32, 96);
                    if (v2_flags & 1) == 0 {
                        v2_zero32(mpt_sl(m, 96, 64, 32));
                    }
                    k = k + 1;
                }
            } else {
                let a = v2_sap(v2_u32(0, wadd(V2_SSCAP, j)));
                if pf_r64(a, V2_SAE, 216) == 1 {
                    v2_sa_ar(a, v2_mra(k));
                    k = k + 1;
                }
            }
            j = wadd(j, 1);
            if c == 1 {
                i = wadd(i, 1);
            }
        }
    }
    return k;
}

// The position a key of owner (k1) with first bytes k2 routes to: the page
// that would hold it, or the owner's first page; V2X_NONE when the owner
// has no page.
fn v2_route(x: V2Idx, k1: u64, k2: u64, first: u64) -> u64 {
    let pos = v2x_find(x, k1, k2);
    if pos == V2X_NONE {
        return first;
    }
    if v2x_k1(v2x_at(x, pos)) != k1 {
        return first;
    }
    return pos;
}

// The insert position for a new run of owner k1 with no pages: before the
// first entry past (k1, 0).
fn v2_ins_pos(x: V2Idx, k1: u64) -> u64 {
    let pos = v2x_find(x, k1, 0);
    if pos == V2X_NONE {
        return V2X_NONE;
    }
    return pos + 1;
}

// A merge's FS page whose staged items only give keys it holds new
// nonzero values (with preimages, of the same raw slot): v2_merge_recs then
// v2_encode would make the same bytes but those values (BIS pages encode
// each key against the page's first, which stays), so each value is
// written over the decoded page pg (d records, staged items [s, e)), the
// bytes after it moved when its length changed (from the last item back,
// so the earlier offsets hold) and the later directory entries with them:
// 1, else 0 with pg untouched (an insert, a delete, a page the values no
// longer fit). Off for tests (v2_nopatch 1: every page encoded again).
const V2_PATCHMAX = 64;
var v2_pt_i: [u64; 64];
var v2_pt_tmp: [u8; 4096];
var v2_nopatch: u64;
var v2_patchck: u64;              // 1 (tests): each patched page against its encoding from the records
var v2_pt_chk: [u8; 4096];
var v2_patches: u64;              // pages patched
var v2_patchno: u64;              // pages encoded again

@span(pg, 4096) fn v2_patch(pg: u64, d: u64, s: u64, e: u64) -> u64 {
    if v2_nopatch == 1 || e <= s || wsub(e, s) > V2_PATCHMAX {
        v2_patchno = wadd(v2_patchno, 1);
        return 0;
    }
    let pre = 0;
    if (v2_flags & 1) != 0 {
        pre = PF_FS_PRE;
    }
    if pf_r8(pg, 4096, 1) != (PF_FS_BIS | pre) {
        v2_patchno = wadd(v2_patchno, 1);
        return 0;
    }
    let np = pf_n(pg, 4096);
    let end = pf_end(pg, 4096);
    if np != d || end > 4096 || wmul(2, np) > wsub(4096, end) {
        v2_patchno = wadd(v2_patchno, 1);
        return 0;
    }
    // every staged item an update of a key the page holds; the growth
    let i = 0;
    let j = s;
    let it = 0;
    let grow = 0;
    let shrink = 0;
    while j < e && it < 16384 fuel 16384 {
        it = it + 1;
        if i >= d || i >= 10922 {
            v2_patchno = wadd(v2_patchno, 1);
            return 0;
        }
        let r = v2_ssp(v2_u32(0, j));
        let dr = v2_decr(i);
        let c = pf_cmp(dr, mpt_sl(r, V2_SSE, 32, 32));
        if c == 0 {
            i = i + 1;
        } else if c == 2 {
            v2_patchno = wadd(v2_patchno, 1);
            return 0;
        } else {
            let val = mpt_sl(r, V2_SSE, 64, 32);
            if v2_z32(val) == 1 {
                v2_patchno = wadd(v2_patchno, 1);
                return 0;
            }
            if pre != 0 && v2_eq32(mpt_sl(r, V2_SSE, 96, 32), mpt_sl(dr, 96, 64, 32)) == 0 {
                v2_patchno = wadd(v2_patchno, 1);
                return 0;
            }
            let nv = 32 - pf_lz(val);
            let ov = 32 - pf_lz(mpt_sl(dr, 96, 32, 32));
            if nv > ov {
                grow = wadd(grow, nv - ov);
            } else {
                shrink = wadd(shrink, ov - nv);
            }
            let q = wsub(j, s);
            if q < V2_PATCHMAX {
                v2_pt_i[q] = i;
            }
            j = j + 1;
            i = i + 1;
        }
    }
    if j < e || grow > 4096 || shrink > 4096 {
        v2_patchno = wadd(v2_patchno, 1);
        return 0;
    }
    // the page after: end + grow - shrink, its directory below the end
    let nend = wsub(wadd(end, grow), shrink);
    if nend > wsub(4096, wmul(2, np)) || wadd(end, grow) > 4096 {
        v2_patchno = wadd(v2_patchno, 1);
        return 0;
    }
    // the page again in one pass into v2_pt_tmp: its bytes up to each
    // item's value length byte, the new length and value, the rest after
    // the old value (directory entry i is decoded record i), then each
    // directory entry moved by the growth of the items before it
    let n = wsub(e, s);
    let tmp = bufaddr(v2_pt_tmp);
    let p = 0;
    let w = 0;
    let t = 0;
    while t < n && t < V2_PATCHMAX fuel V2_PATCHMAX {
        let ii = v2_pt_i[t];
        let r2 = v2_ssp(v2_u32(0, wadd(s, t)));
        let val2 = mpt_sl(r2, V2_SSE, 64, 32);
        let off = pf_r16(pg, 4096, wsub(4096, wmul(2, wadd(ii, 1))));
        let sp = pf_r8(pg, 4096, off);
        if sp > 31 {
            return v2_halt(V2_HALT + 31);
        }
        let vo = wadd(off, 33 - sp);
        let ov2 = pf_r8(pg, 4096, vo);
        let nv2 = 32 - pf_lz(val2);
        if ov2 > 32 || vo < p || wadd(vo, 1 + ov2) > end || wadd(w, wsub(vo, p)) > 4000 {
            return v2_halt(V2_HALT + 31);
        }
        rlp_copy_from(tmp, 4096, w, pg, 4096, p, wsub(vo, p));
        w = wadd(w, wsub(vo, p));
        pf_w8(tmp, 4096, w, nv2);
        pf_cpf(tmp, 4096, wadd(w, 1), val2, 32, 32 - nv2, nv2);
        w = wadd(w, 1 + nv2);
        p = wadd(vo, 1 + ov2);
        t = t + 1;
    }
    if p > end || wadd(w, wsub(end, p)) != nend {
        return v2_halt(V2_HALT + 31);
    }
    rlp_copy_from(tmp, 4096, w, pg, 4096, p, wsub(end, p));
    // the directory: entry k after the items before it
    let dlt = 0;
    let q = 0;
    let k = 0;
    while k < np && k < 2048 fuel 2048 {
        let dp = wsub(4096, wmul(2, wadd(k, 1)));
        let o = pf_r16(pg, 4096, dp);
        pf_w16(pg, 4096, dp, wadd(o, dlt) & 0xFFFF);
        // the items at k or before change the offsets after k
        while q < n && q < V2_PATCHMAX && v2_pt_i[q] <= k fuel V2_PATCHMAX {
            let r3 = v2_ssp(v2_u32(0, wadd(s, q)));
            let nv3 = 32 - pf_lz(mpt_sl(r3, V2_SSE, 64, 32));
            let ov3 = 32 - pf_lz(mpt_sl(v2_decr(v2_pt_i[q]), 96, 32, 32));
            dlt = wsub(wadd(dlt, nv3), ov3);
            q = q + 1;
        }
        k = k + 1;
    }
    rlp_copy_from(pg, 4096, 0, tmp, 4096, 0, nend);
    let cend = nend;
    pf_w16(pg, 4096, 4, cend);
    v2_patches = wadd(v2_patches, 1);
    if v2_patchck == 1 {
        v2_patch_check(pg, d, s, e);
    }
    return 1;
}

// Tests (v2_patchck): the patched page pg against the page v2_merge_recs
// and the encoder make of the same records (when they fit one page):
// every byte from the flags to the page's end and its directory alike, or
// a halt (V2_HALT + 32).
@span(pg, 4096) fn v2_patch_check(pg: u64, d: u64, s: u64, e: u64) -> u64 {
    let n = v2_merge_recs(V2Idx.Fs, d, s, e);
    let c = bufaddr(v2_pt_chk);
    let mode = PF_FS_BIS;
    if (v2_flags & 1) != 0 {
        mode = mode | PF_FS_PRE;
    }
    pf_fs_init(c, 4096, mpt_sl(pg, 4096, 16, 32), mode);
    let i = 0;
    while i < n && i < V2_MRCAP fuel V2_MRCAP {
        let r = v2_mrs(i);
        if pf_fs_addp(c, 4096, r, mpt_sl(r, 96, 32, 32), mpt_sl(r, 96, 64, 32)) == 0 {
            return 0;
        }
        i = i + 1;
    }
    let end = pf_end(pg, 4096);
    if pf_end(c, 4096) != end || pf_n(c, 4096) != pf_n(pg, 4096) || pf_r8(c, 4096, 1) != pf_r8(pg, 4096, 1) || end > 4096 {
        return v2_halt(V2_HALT + 32);
    }
    let k = 16;
    while k < end && k < 4096 fuel 4096 {
        if pf_r8(c, 4096, k) != pf_r8(pg, 4096, k) {
            return v2_halt(V2_HALT + 32);
        }
        k = k + 1;
    }
    let dn = wmul(2, pf_n(pg, 4096));
    let k2 = wsub(4096, dn);
    while k2 < 4096 fuel 4096 {
        if pf_r8(c, 4096, k2) != pf_r8(pg, 4096, k2) {
            return v2_halt(V2_HALT + 32);
        }
        k2 = k2 + 1;
    }
    return 0;
}

// Tests: the patched pages checked against their encodings (1), or not.
fn v2_patch_checks(on: u64) -> u64 {
    v2_patchck = on & 1;
    return 0;
}

// The page rewrite of one owner's (or, x = V2Idx.Fa, the accounts') sorted
// staged items [i, j) of kind: ops on index x.
@span(owner, 32) fn v2_rewrite(x: V2Idx, owner: u64, wiped: u64, i: u64, j: u64) -> u64 {
    let kind = 0;
    let k1 = 0;
    let pkind = PageKind.Fa;
    if x == V2Idx.Fs {
        k1 = v2_k8(owner);
        pkind = PageKind.Fs;
    } else {
        kind = 1;
    }
    let first = v2_first(x, k1);
    if v2_canary == 4 && wiped == 1 && first != V2X_NONE {
        wiped = 0;
    }
    if first == V2X_NONE || wiped == 1 {
        // a new run: every staged item that exists after the batch
        let n = v2_merge_recs(x, 0, i, j);
        if first == V2X_NONE {
            if n > 0 {
                v2x_op_begin(v2_ins_pos(x, k1), V2xOp.Insert);
                v2_encode(x, owner, n);
            }
            return 0;
        }
        // wiped: the new run replaces the first page, the rest go
        let pos = first;
        let it = 0;
        while pos != V2X_NONE && it < 4294967296 fuel 4294967296 {
            it = it + 1;
            let e = v2x_at(x, pos);
            if v2x_k1(e) != k1 {
                break;
            }
            v2x_op_begin(pos, V2xOp.Replace);
            v2_pfree_later(v2x_pid(e));
            if pos == first {
                v2_encode(x, owner, n);
            }
            pos = v2x_next(x, pos);
        }
        return 0;
    }
    let s = i;
    let it3 = 0;
    while s < j && it3 < V2_SSCAP fuel V2_SSCAP {
        it3 = it3 + 1;
        let pos2 = v2_route(x, k1, v2_sk8(kind, s), first);
        let e2 = wadd(s, 1);
        let it4 = 0;
        while e2 < j && v2_route(x, k1, v2_sk8(kind, e2), first) == pos2 && it4 < V2_SSCAP fuel V2_SSCAP {
            e2 = e2 + 1;
            it4 = it4 + 1;
        }
        let ent = v2x_at(x, pos2);
        let pg = v2_pgb(0);
        if v2_pget(v2x_pid(ent), v2x_cs(ent), pkind, pg) == 0 {
            return 2;
        }
        let d = v2_decode(x, pg, owner);
        if v2_bad != 0 {
            return 2;
        }
        if x == V2Idx.Fs && d > 0 && v2_patch(pg, d, s, e2) == 1 {
            // every item a new value of a key the page holds, as long as
            // the old one: the page's own bytes with the values written over
            v2x_op_begin(pos2, V2xOp.Replace);
            v2_pfree_later(v2x_pid(ent));
            let pid = v2_pnew(pg);
            v2x_op_ent(k1, v2_k8(v2_decr(0)), pid, pf_r32(pg, 4096, 12));
        } else {
            let n2 = v2_merge_recs(x, d, s, e2);
            v2x_op_begin(pos2, V2xOp.Replace);
            v2_pfree_later(v2x_pid(ent));
            v2_encode(x, owner, n2);
        }
        s = e2;
    }
    return 0;
}

// --- commit: codes, tries, TT and index pages, meta, superblock -----------------

fn v2_commit_codes() -> u64 {
    let c = 0;
    while c < v2_ncs && c < V2_CSCAP fuel V2_CSCAP {
        let cs = v2_csp(c);
        if v2_code_find(cs) == V2_NONE {
            let off = pf_r64(cs, 48, 32);
            let len = pf_r64(cs, 48, 40);
            if len > V2_CBUF || v2_cp == 0 || v2_cbuf == 0 {
                return 9;
            }
            let np = (len + 4047) / 4048;
            if v2_ncd >= V2_CCAP || v2_cphw > V2_CPCAP || np > V2_CPCAP - v2_cphw {
                return 9;
            }
            let p0 = v2_cphw;
            let j = 0;
            let done = 0;
            while j < np && j < V2_CPCAP fuel V2_CPCAP {
                let pg = v2_pgb(2);
                pf_page_init(pg, 4096, PageKind.Code, 0, PF_HDR, cs);
                let m = wsub(len, done);
                if m > 4048 {
                    m = 4048;
                }
                rlp_copy_from(pg, 4096, 48, v2_cbuf, V2_CBUF, wadd(off, done), m);
                pf_w16(pg, 4096, 4, 48 + m);
                let pid = v2_pnew(pg);
                pf_w64(v2_cp, V2_CPB, wmul(wadd(p0, j), 8), pid | (pf_r32(pg, 4096, 12) << 32));
                done = wadd(done, m);
                j = j + 1;
            }
            let nhw = p0 + np;
            if nhw > V2_CPCAP {
                return 9;
            }
            v2_cphw = nhw;
            // sorted insert
            let k = v2_ncd;
            let it = 0;
            while k > 0 && it < V2_CCAP fuel V2_CCAP {
                it = it + 1;
                if pf_cmp(v2_cdp(k - 1), cs) != 2 {
                    break;
                }
                rlp_copy_from(v2_cdp(k), V2_CE, 0, v2_cdp(k - 1), V2_CE, 0, V2_CE);
                k = k - 1;
            }
            let ce = v2_cdp(k);
            v2_cp32(ce, cs);
            pf_w64(ce, V2_CE, 32, len);
            pf_w64(ce, V2_CE, 40, p0);
            v2_ncd = v2_ncd + 1;
        }
        c = c + 1;
    }
    return 0;
}

// Trie t's summaries rebuilt from its stored leaves (a new trie: every
// summary EMPTY, TT pages dirty).
fn v2_trie_fill(t: u64) -> u64 {
    let r = v2_trp(t);
    let d = v2_tr_d(r);
    let x = V2Idx.Fs;
    if pf_r64(r, V2_TRE, 40) == 1 {
        x = V2Idx.Fa;
    }
    let nb = v2_p16(d);
    let b = 0;
    while b < nb && b < 16777216 fuel 16777216 {
        let n = v2_read_leaves(x, r, v2_lo8(b, d), v2_hi8(b, d), 0);
        let bs = v2_bs(0);
        v2_build(66, 0, 0, n, d, bs);
        v2_lv_put(t, d, b, bs);
        b = b + 1;
    }
    let k = d;
    let it5 = 0;
    while k > 0 && it5 < 7 fuel 7 {
        it5 = it5 + 1;
        k = k - 1;
        let m = v2_p16(k);
        let i = 0;
        while i < m && i < 16777216 fuel 16777216 {
            v2_fix(t, k, i);
            i = i + 1;
        }
    }
    return 0;
}

// The bucket depth for a trie of n leaves: the least D >= 1 with at most
// v2_bucket leaves per bucket on average (at most V2_DMAX).
@total fn v2_depth_for(n: u64) -> u64 {
    let d = 1;
    while d < V2_DMAX && n / v2_p16(d) > v2_bk() fuel 6 {
        d = d + 1;
    }
    return d;
}

// After the page rewrite: wiped owners' tries dropped, tries made for
// owners past 2 buckets, tries past 4 buckets per leaf deeper.
fn v2_commit_tries() -> u64 {
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let a = v2_sap(q);
        let hk = mpt_sl(a, V2_SAE, 32, 32);
        let op = pf_r64(a, V2_SAE, 64);
        let n = pf_r64(a, V2_SAE, 232);
        let whole = pf_r64(a, V2_SAE, 240);
        let t = v2_trie_find(hk);
        if (op & V2_OP_WIPE) != 0 && t != V2_NONE {
            v2_trie_drop(t);
            t = V2_NONE;
        }
        if pf_r64(a, V2_SAE, 208) == 1 {
            if t == V2_NONE && whole == 1 && n > 2 * v2_bk() {
                let t2 = v2_trie_new(hk, 0, v2_depth_for(n));
                v2_trie_fill(t2);
            } else if t != V2_NONE {
                let d = v2_tr_d(v2_trp(t));
                let cnt = v2_s_cnt(v2_sp(t, 0, 0));
                if d < V2_DMAX && cnt / v2_p16(d) > 4 * v2_bk() {
                    v2_trie_drop(t);
                    let t3 = v2_trie_new(hk, 0, v2_depth_for(cnt));
                    v2_trie_fill(t3);
                }
            }
        }
        q = q + 1;
    }
    // the account trie
    let r0 = v2_trp(0);
    let d0 = v2_tr_d(r0);
    let n0 = v2_acct_n;
    if d0 >= 1 {
        n0 = v2_s_cnt(v2_sp(0, 0, 0));
    }
    if (d0 == 0 && n0 > 2 * v2_bk()) || (d0 >= 1 && d0 < V2_DMAX && n0 / v2_p16(d0) > 4 * v2_bk()) {
        v2_acct_trie_rebuild(v2_depth_for(n0));
    }
    return 0;
}

// The account trie (t = 0) at depth d: a new trie record in slot 0.
fn v2_acct_trie_rebuild(d: u64) -> u64 {
    let r = v2_trp(0);
    let ttn = pf_r64(r, V2_TRE, 64);
    let j = 0;
    while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
        v2_pfree_later(pf_r32(v2_ttp(0, j), 16, 0));
        j = j + 1;
    }
    // a new record for t = 0: v2_trie_new appends, so build in place
    let ents = v2_lbase(d + 1);
    let ttn2 = (v2_p16(d) + V2_TPP - 1) / V2_TPP;
    let bytes = ents * V2_SE;
    if v2_lvhw > V2_LVB || bytes > V2_LVB - v2_lvhw || v2_tthw > V2_TTCAP || ttn2 > V2_TTCAP - v2_tthw {
        return v2_halt(V2_HALT + 4);
    }
    pf_w64(r, V2_TRE, 32, d);
    pf_w64(r, V2_TRE, 48, v2_lvhw);
    pf_w64(r, V2_TRE, 56, ents);
    pf_w64(r, V2_TRE, 64, ttn2);
    pf_w64(r, V2_TRE, 72, v2_tthw);
    if v2_lv == 0 {
        exit(V2_HALT);
    }
    pf_zero(mpt_sl(v2_lv, V2_LVB, v2_lvhw, bytes), bytes);
    let nh = v2_lvhw + bytes;
    let nt = v2_tthw + ttn2;
    if nh > V2_LVB || nt > V2_TTCAP {
        return v2_halt(V2_HALT + 4);
    }
    v2_lvhw = nh;
    v2_tthw = nt;
    let k = 0;
    while k < ttn2 && k < V2_TTCAP fuel V2_TTCAP {
        let e = v2_ttp(0, k);
        pf_w64(e, 16, 0, 0);
        pf_w64(e, 16, 8, 1);
        k = k + 1;
    }
    return v2_trie_fill(0);
}

// Summary s as a TT page stores it (V2_TE bytes at te): the key of a LEAF,
// else the hash | kind u8 | lcp u8 | 0 u16 | cnt u32.
@span(s, V2_SE, te, V2_TE) fn v2_tt_enc(s: u64, te: u64) -> u64 {
    if v2_s_kind(s) == V2Kind.Leaf {
        rlp_copy_from(te, V2_TE, 0, s, V2_SE, 32, 32);
    } else {
        rlp_copy_from(te, V2_TE, 0, s, V2_SE, 0, 32);
    }
    pf_w8(te, V2_TE, 32, v2_s_kind(s));
    pf_w8(te, V2_TE, 33, v2_s_lcp(s));
    pf_w16(te, V2_TE, 34, 0);
    pf_w32(te, V2_TE, 36, v2_s_cnt(s));
    return 0;
}

// Bucket b of trie t (depth d2) from its TT entry te: 0, or 2 (corrupt).
// A LEAF's value and a NODE's key above an extension stay unknown until
// v2_lazy reads the bucket's leaves.
@span(te, V2_TE) fn v2_tt_dec(t: u64, d2: u64, b: u64, te: u64) -> u64 {
    let s = v2_sp(t, d2, b);
    pf_zero(s, V2_SE);
    let kind = V2Kind(pf_r8(te, V2_TE, 32));
    let lcp = pf_r8(te, V2_TE, 33);
    if kind > V2Kind.Node || (kind == V2Kind.Node && (lcp < d2 || lcp > 63)) {
        v2_corrupt(2);
        return 2;
    }
    store8(s + 64, kind);
    store8(s + 65, lcp);
    pf_w32(s, V2_SE, 68, pf_r32(te, V2_TE, 36));
    if kind == V2Kind.Leaf {
        rlp_copy_from(s, V2_SE, 32, te, V2_TE, 0, 32);
    } else {
        rlp_copy_from(s, V2_SE, 0, te, V2_TE, 0, 32);
    }
    if kind == V2Kind.Node && lcp == d2 {
        store8(s + 66, 1);
    }
    return 0;
}

// Every summary above trie t's buckets recomputed, deepest level first.
fn v2_fix_up(t: u64) -> u64 {
    let k = v2_tr_d(v2_trp(t));
    let it6 = 0;
    while k > 0 && it6 < 7 fuel 7 {
        it6 = it6 + 1;
        k = k - 1;
        let m = v2_p16(k);
        let i2 = 0;
        while i2 < m && i2 < 16777216 fuel 16777216 {
            v2_fix(t, k, i2);
            i2 = i2 + 1;
        }
    }
    return 0;
}

// Every dirty TT page of every live trie written (copy-on-write).
fn v2_write_tt() -> u64 {
    let t = 0;
    while t < v2_ntr && t < V2_TCAP fuel V2_TCAP {
        let r = v2_trp(t);
        let d = v2_tr_d(r);
        if pf_r64(r, V2_TRE, 80) == 1 && d >= 1 {
            let ttn = pf_r64(r, V2_TRE, 64);
            let nb = v2_p16(d);
            let j = 0;
            while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
                let e = v2_ttp(t, j);
                if pf_r64(e, 16, 8) != 0 {
                    let pg = v2_pgb(1);
                    pf_page_init(pg, 4096, PageKind.Tt, 0, PF_HDR, r);
                    let i = 0;
                    let b0 = j * V2_TPP;
                    while i < V2_TPP && b0 + i < nb fuel V2_TPP {
                        v2_tt_enc(v2_sp(t, d, b0 + i), mpt_sl(pg, 4096, PF_HDR + i * V2_TE, V2_TE));
                        i = i + 1;
                    }
                    pf_w16(pg, 4096, 2, i);
                    pf_w16(pg, 4096, 4, PF_HDR + i * V2_TE);
                    v2_pfree_later(pf_r32(e, 16, 0));
                    let pid = v2_pnew(pg);
                    pf_w32(e, 16, 0, pid);
                    pf_w32(e, 16, 4, pf_r32(pg, 4096, 12));
                    pf_w64(e, 16, 8, 0);
                }
                j = j + 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// Every dirty index chunk written (copy-on-write).
fn v2_write_ix() -> u64 {
    let x = 0;
    while x < 2 fuel 2 {
        let nc = v2x_nchunks(x);
        let ci = 0;
        while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
            if v2x_dirty(x, ci) != 0 {
                let pg = v2x_cpage(x, ci);
                let n = v2x_dn(v2x_de(x, ci));
                let own = bufaddr(v2_key2);
                v2_zero32(own);
                // the header, keeping the entries
                pf_w8(pg, 4096, 0, PageKind.Ix);
                pf_w8(pg, 4096, 1, x);
                pf_w16(pg, 4096, 2, n);
                pf_w16(pg, 4096, 4, PF_HDR + n * V2X_IE);
                let old = pf_r32(v2x_de(x, ci), V2X_DE, 24);
                v2_pfree_later(old);
                let pid = v2_pnew(pg);
                v2x_set_written(x, ci, pid, pf_r32(pg, 4096, 12));
            }
            ci = ci + 1;
        }
        x = x + 1;
    }
    let g = 0;
    while g < v2x_gone_n() && g < V2X_CBCAP fuel V2X_CBCAP {
        v2_pfree_later(v2x_gone_pid(g));
        g = g + 1;
    }
    v2x_gone_clear();
    return 0;
}

// --- the meta chain ---------------------------------------------------------------
// u64 words, little-endian: magic, format, flags, chunks FA, chunks FS,
// tries, codes, code pages, meta length; FA then FS directory records
// (k1, k2, pid | cs << 32); per live trie: owner (4 words), D, kind, TT
// pages, then pid | cs << 32 per TT page; per code: hash (4 words), len,
// first code page; code pages (pid | cs << 32); the meta bytes (32 words).

fn v2_mw(w: u64) -> u64 {
    if v2_mb == 0 || v2_mbn > V2_MBB - 8 {
        return v2_halt(V2_HALT + 15);
    }
    pf_w64(v2_mb, V2_MBB, v2_mbn, w);
    let nm = v2_mbn + 8;
    if nm > V2_MBB {
        return v2_halt(V2_HALT + 15);
    }
    v2_mbn = nm;
    return 0;
}

@span(p, 32) fn v2_mw32(p: u64) -> u64 {
    v2_mw(load64(p));
    v2_mw(load64(p + 8));
    v2_mw(load64(p + 16));
    v2_mw(load64(p + 24));
    return 0;
}

fn v2_meta_build() -> u64 {
    v2_mbn = 0;
    let live = 0;
    let t = 0;
    while t < v2_ntr && t < V2_TCAP fuel V2_TCAP {
        if pf_r64(v2_trp(t), V2_TRE, 80) == 1 {
            live = wadd(live, 1);
        }
        t = t + 1;
    }
    v2_mw(0x324154454D3256);
    v2_mw(V2_FMT);
    v2_mw(v2_flags);
    v2_mw(v2x_nchunks(V2Idx.Fa));
    v2_mw(v2x_nchunks(V2Idx.Fs));
    v2_mw(live);
    v2_mw(v2_ncd);
    v2_mw(v2_cphw);
    v2_mw(v2_metan);
    let x = 0;
    while x < 2 fuel 2 {
        let nc = v2x_nchunks(x);
        let ci = 0;
        while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
            let d = v2x_de(x, ci);
            v2_mw(pf_r64(d, V2X_DE, 0));
            v2_mw(pf_r64(d, V2X_DE, 8));
            v2_mw(pf_r32(d, V2X_DE, 24) | (pf_r32(d, V2X_DE, 28) << 32));
            ci = ci + 1;
        }
        x = x + 1;
    }
    let t2 = 0;
    while t2 < v2_ntr && t2 < V2_TCAP fuel V2_TCAP {
        let r = v2_trp(t2);
        if pf_r64(r, V2_TRE, 80) == 1 {
            v2_mw32(r);
            v2_mw(v2_tr_d(r));
            v2_mw(pf_r64(r, V2_TRE, 40));
            let ttn = pf_r64(r, V2_TRE, 64);
            v2_mw(ttn);
            let j = 0;
            while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
                let e = v2_ttp(t2, j);
                v2_mw(pf_r32(e, 16, 0) | (pf_r32(e, 16, 4) << 32));
                j = j + 1;
            }
        }
        t2 = t2 + 1;
    }
    let c = 0;
    while c < v2_ncd && c < V2_CCAP fuel V2_CCAP {
        let ce = v2_cdp(c);
        v2_mw32(ce);
        v2_mw(pf_r64(ce, V2_CE, 32));
        v2_mw(pf_r64(ce, V2_CE, 40));
        c = c + 1;
    }
    let p = 0;
    if v2_cp == 0 {
        exit(V2_HALT);
    }
    while p < v2_cphw && p < V2_CPCAP fuel V2_CPCAP {
        v2_mw(pf_r64(v2_cp, V2_CPB, p * 8));
        p = p + 1;
    }
    let m = 0;
    while m < 256 fuel 32 {
        v2_mw(pf_r64(bufaddr(v2_metab), 256, m));
        m = m + 8;
    }
    return 0;
}

var v2_meta_pid: u64;
var v2_meta_cs: u64;
var v2_meta_np: u64;
// the meta chain's pages (freed by the next commit)
@range(1048577) var v2_nmpl: u64;

// The meta stream as a chain of META pages, last first (each names the
// next page's id and checksum at 16 and 24): its first page and checksum.
fn v2_meta_write() -> u64 {
    let pay = 4096 - PF_HDR;
    let np = (v2_mbn + pay - 1) / pay;
    if np == 0 || np > 1048576 || v2_mpl == 0 {
        return v2_halt(V2_HALT + 15);
    }
    // the old chain goes with this commit
    let q = 0;
    while q < v2_nmpl && q < 1048576 fuel 1048576 {
        v2_pfree_later(pf_r32(v2_mpl, 4194304, 4 * q));
        q = q + 1;
    }
    let next = 0;
    let ncs = 0;
    let k = 0;
    while k < np && k < 1048576 fuel 1048576 {
        let j = wsub(wsub(np, 1), k);
        let pg = v2_pgb(1);
        let own = bufaddr(v2_key2);
        v2_zero32(own);
        pf_page_init(pg, 4096, PageKind.Meta, 0, PF_HDR, own);
        let off = wmul(j, pay);
        let m = wsub(v2_mbn, off);
        if m > pay {
            m = pay;
        }
        if v2_mb == 0 {
            exit(V2_HALT);
        }
        rlp_copy_from(pg, 4096, PF_HDR, v2_mb, V2_MBB, off, m);
        pf_w16(pg, 4096, 4, PF_HDR + m);
        pf_w64(pg, 4096, 16, next);
        pf_w64(pg, 4096, 24, ncs);
        let pid = v2_pnew(pg);
        if j >= 1048576 || v2_mpl == 0 {
            return v2_halt(V2_HALT);
        }
        pf_w32(v2_mpl, 4194304, 4 * j, pid);
        next = pid;
        ncs = pf_r32(pg, 4096, 12);
        k = k + 1;
    }
    v2_nmpl = np;
    v2_meta_pid = next;
    v2_meta_cs = ncs;
    v2_meta_np = np;
    return 0;
}

// Superblock (page gen % 2): 0 magic | 8 format | 16 gen | 24 block |
// 32 root | 64 meta page | 72 meta pages | 80 meta checksum | 88 meta bytes
// | 96 file pages | 104 flags | 112 import in progress | 120 WAL low water |
// 128 its seq | 136 WAL id (store/v2_wal.tl) | 504 checksum of bytes 0..504.

// The bulk import is over: the next commit's superblock opens.
@total fn v2_import_done() -> u64 {
    v2_importing = 0;
    return 0;
}
@total @span(p, 512) fn v2_sbsum(p: u64) -> u64 {
    let s = 0x6A09E667F3BCC909;
    let i = 0;
    while i < 504 fuel 63 {
        s = wmul(s ^ load64(p + i), 0x9E3779B97F4A7C15);
        s = s ^ (s >> 29);
        i = i + 8;
    }
    return s;
}

fn v2_sb_write(gen: u64) -> u64 {
    let pg = v2_pgb(1);
    pf_zero(pg, 4096);
    pf_w64(pg, 4096, 0, 0x5250555332564C54);
    pf_w64(pg, 4096, 8, V2_FMT);
    pf_w64(pg, 4096, 16, gen);
    pf_w64(pg, 4096, 24, v2_blk);
    rlp_copy_from(pg, 4096, 32, bufaddr(v2_root_c), 32, 0, 32);
    pf_w64(pg, 4096, 64, v2_meta_pid);
    pf_w64(pg, 4096, 72, v2_meta_np);
    pf_w64(pg, 4096, 80, v2_meta_cs);
    pf_w64(pg, 4096, 88, v2_mbn);
    pf_w64(pg, 4096, 96, v2_np);
    pf_w64(pg, 4096, 104, v2_flags);
    pf_w64(pg, 4096, 112, v2_importing);
    pf_w64(pg, 4096, 120, v2_wal_lw);
    pf_w64(pg, 4096, 128, v2_wal_seq);
    pf_w64(pg, 4096, 136, v2_wal_id);
    pf_w64(pg, 4096, 504, v2_sbsum(mpt_sl(pg, 4096, 0, 512)));
    v2_writes = wadd(v2_writes, 1);
    if v2d_write((gen % 2) * 4096, pg, 4096) != 0 {
        return v2_halt(78);
    }
    return 0;
}

// The commit's tail: meta chain, fsync, superblock, fsync, then the pages
// it stopped naming are free.
fn v2_durable() -> u64 {
    v2_meta_build();
    v2_meta_write();
    if v2_canary != 1 && v2d_sync() != 0 {
        return v2_halt(78);
    }
    let g = wadd(v2_gen, 1);
    v2_sb_write(g);
    if v2d_sync() != 0 {
        return v2_halt(78);
    }
    v2_gen = g;
    return v2_free_pending();
}

// The pages the last durable superblock stopped naming, onto the free list.
fn v2_free_pending() -> u64 {
    let i = 0;
    while i < v2_npf && i < V2_PFCAP fuel V2_PFCAP {
        if v2_nfl >= V2_FLCAP {
            return v2_halt(V2_HALT + 2);
        }
        v2_plw(0, v2_nfl, v2_pl(1, i));
        v2_nfl = v2_nfl + 1;
        i = i + 1;
    }
    v2_npf = 0;
    return 0;
}

// The staged writes durable as block's state (its root the pending one).
fn v2_commit(block: u64) -> u64 {
    if v2_isopen == 0 {
        return 12;
    }
    if v2l_n > 0 {
        // finalized blocks wait in delta layers: store/v2_wal.tl commits
        return 14;
    }
    if v2_pending == 0 || v2_root_ver != v2_stage_ver {
        let rc = v2_root_pending(bufaddr(v2_tmp));
        if rc != 0 {
            return rc;
        }
    }
    let rc3 = v2_commit_data(1);
    if rc3 != 0 {
        return rc3;
    }
    v2_blk = block;
    v2_cp32(bufaddr(v2_root_c), bufaddr(v2_pend_root));
    v2_durable();
    v2_nbkt = 0;
    v2_pending = 0;
    v2_abort();
    return 0;
}

// The rooted staged batch as pages (copy-on-write, not yet durable): codes,
// FS and FA pages, the summaries kept, then (tries 1) the tries promoted,
// deepened or dropped, and the dirty TT pages and index chunks: 0, or 2.
fn v2_commit_data(tries: u64) -> u64 {
    v2_undo_on = 0;
    let rc2 = v2_commit_codes();
    if rc2 != 0 {
        return rc2;
    }
    // FS: owners in haddr order (every owner with staged slots has a staged
    // account: v2_put_slot makes one)
    v2x_ops_begin(V2Idx.Fs);
    let i = 0;
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let sa = v2_sap(v2_u32(0, V2_SSCAP + q));
        let hk = mpt_sl(sa, V2_SAE, 32, 32);
        let j = i;
        while j < v2_nso && v2_eq32(v2_ssp(v2_u32(0, j)), hk) == 1 && j < V2_SSCAP fuel V2_SSCAP {
            j = j + 1;
        }
        let wiped = 0;
        if (pf_r64(sa, V2_SAE, 64) & V2_OP_WIPE) != 0 {
            wiped = 1;
        }
        if j > i || wiped == 1 {
            if v2_rewrite(V2Idx.Fs, hk, wiped, i, j) != 0 {
                return 2;
            }
        }
        i = j;
        q = q + 1;
    }
    if i != v2_nso {
        return v2_halt(V2_HALT + 16);
    }
    v2x_ops_apply();
    // FA: the accounts whose leaf changes
    v2x_ops_begin(V2Idx.Fa);
    let zero = bufaddr(v2_val);
    v2_zero32(zero);
    if v2_fa_rewrite(zero) != 0 {
        return 2;
    }
    v2x_ops_apply();
    v2_undo_keep();
    if tries == 1 {
        v2_commit_tries();
    }
    if v2_bad != 0 {
        return 2;
    }
    v2_write_tt();
    v2_write_ix();
    return 0;
}

// The FA rewrite over the staged accounts whose leaf changes (in haddr
// order: the routing walks them as one run).
@span(zero, 32) fn v2_fa_rewrite(zero: u64) -> u64 {
    // compact the dirty accounts to the front of the account order
    let n = 0;
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let id = v2_u32(0, V2_SSCAP + q);
        if v2_sa_dirty(v2_sap(id)) == 1 {
            v2_u32w(0, wadd(V2_SSCAP, n), id);
            n = wadd(n, 1);
        }
        q = q + 1;
    }
    return v2_rewrite(V2Idx.Fa, zero, 0, 0, n);
}


// --- open, create, close --------------------------------------------------------

fn v2_reset() -> u64 {
    v2_pc_clear();
    v2_abort();
    v2l_reset();
    v2_wal_lw = 0;
    v2_wal_seq = 0;
    v2_wal_id = 0;
    v2x_reset();
    v2_ntr = 0;
    v2_ntso = 0;
    v2_lvhw = 0;
    v2_tthw = 0;
    v2_vhw = 1;
    v2_nvf = 0;
    v2_nfl = 0;
    v2_npf = 0;
    v2_ncd = 0;
    v2_cphw = 0;
    v2_nmpl = 0;
    v2_metan = 0;
    v2_nun = 0;
    v2_nua = 0;
    v2_nuf = 0;
    v2_ubn = 0;
    v2_uba = 0;
    v2_ubf = 0;
    v2_bad = 0;
    v2_pending = 0;
    v2_undo_on = 0;
    v2_it_on = 0;
    v2_ai_on = 0;
    v2_nbkt = 0;
    return 0;
}

// A fresh, empty datadir at path (flags 1: keep slot preimages), committed
// at block 0 with the empty root: 0, or 6/7 as v2d_open.
@span(path, 4096) fn v2_create(path: u64, flags: u64) -> u64 {
    v2_setup();
    if v2_isopen == 1 {
        return 6;
    }
    let rc = v2d_open(path, 1);
    if rc > 1 {
        return rc;
    }
    v2_reset();
    v2_flags = flags & 1;
    // flags 2: a bulk import follows; the datadir does not open (5) until
    // the commit that ends it (v2_import_done)
    v2_importing = (flags >> 1) & 1;
    v2_np = 2;
    if v2d_grow(8192) != 0 {
        v2d_close();
        return 7;
    }
    // both superblock slots invalid first: a reused device keeps nothing
    let pg = v2_pgb(1);
    pf_zero(pg, 4096);
    v2d_write(0, pg, 4096);
    v2d_write(4096, pg, 4096);
    let zero = bufaddr(v2_key2);
    v2_zero32(zero);
    v2_trie_new(zero, 1, 0);
    v2_gen = 0;
    v2_blk = 0;
    v2_cp32(bufaddr(v2_root_c), bufaddr(v2_eroot));
    v2_isopen = 1;
    v2_durable();
    return 0;
}

@span(pg, 4096) fn v2_sb_ok(pg: u64) -> u64 {
    if pf_r64(pg, 4096, 0) != 0x5250555332564C54 || pf_r64(pg, 4096, 8) != V2_FMT {
        return 0;
    }
    if pf_r64(pg, 4096, 504) != v2_sbsum(mpt_sl(pg, 4096, 0, 512)) {
        return 0;
    }
    return 1;
}

// The meta chain of superblock sb into v2_mb and parsed: 0, or 2 corrupt.
@span(sb, 4096) fn v2_load(sb: u64) -> u64 {
    let rc = v2_load_chain(sb);
    if rc != 0 {
        return rc;
    }
    return v2_parse();
}

// The meta chain of superblock sb into v2_mb (its pages in v2_mpl, its
// first page in v2_meta_pid/np/cs, as the next superblock written names
// it), and the file's pages from it: 0, or 2 corrupt.
@span(sb, 4096) fn v2_load_chain(sb: u64) -> u64 {
    let pid = pf_r64(sb, 4096, 64);
    let np = pf_r64(sb, 4096, 72);
    let cs = pf_r64(sb, 4096, 80);
    let bytes = pf_r64(sb, 4096, 88);
    v2_np = pf_r64(sb, 4096, 96);
    v2_meta_pid = pid;
    v2_meta_np = np;
    v2_meta_cs = cs;
    if np == 0 || np > 1048576 || bytes > V2_MBB || v2_mb == 0 || v2_mpl == 0 {
        return 2;
    }
    let off = 0;
    let k = 0;
    while k < np && k < 1048576 fuel 1048576 {
        let pg = v2_pgb(4);
        if v2_pget(pid, cs, PageKind.Meta, pg) == 0 {
            return 2;
        }
        let m = pf_end(pg, 4096);
        if m < PF_HDR || m > 4096 {
            return 2;
        }
        m = m - PF_HDR;
        if off > V2_MBB || m > V2_MBB - off {
            return 2;
        }
        rlp_copy_from(v2_mb, V2_MBB, off, pg, 4096, PF_HDR, m);
        off = off + m;
        pf_w32(v2_mpl, 4194304, 4 * k, pid);
        pid = pf_r64(pg, 4096, 16);
        cs = pf_r64(pg, 4096, 24);
        k = k + 1;
    }
    v2_nmpl = np;
    if off != bytes {
        return 2;
    }
    v2_mbn = bytes;
    return 0;
}

var v2_mrp: u64;                  // the meta stream's read position

fn v2_mr8() -> u64 {
    if v2_mb == 0 || v2_mrp > v2_mbn || v2_mbn - v2_mrp < 8 || v2_mbn > V2_MBB {
        v2_corrupt(2);
        return 0;
    }
    let w = pf_r64(v2_mb, V2_MBB, v2_mrp);
    v2_mrp = v2_mrp + 8;
    return w;
}

@span(p, 32) fn v2_mr32(p: u64) -> u64 {
    store64(p, v2_mr8());
    store64(p + 8, v2_mr8());
    store64(p + 16, v2_mr8());
    store64(p + 24, v2_mr8());
    return 0;
}

fn v2_parse() -> u64 {
    v2_mrp = 0;
    if v2_mr8() != 0x324154454D3256 || v2_mr8() != V2_FMT {
        return 2;
    }
    v2_flags = v2_mr8() & 1;
    let nfa = v2_mr8();
    let nfs = v2_mr8();
    let ntr = v2_mr8();
    let ncd = v2_mr8();
    let ncp = v2_mr8();
    v2_metan = v2_mr8();
    if nfa > V2X_DCAP || nfs > V2X_DCAP || ntr > V2_TCAP || ntr == 0 || ncd > V2_CCAP || ncp > V2_CPCAP || v2_metan > 256 {
        return 2;
    }
    let x = 0;
    while x < 2 fuel 2 {
        let nc = nfa;
        if x == 1 {
            nc = nfs;
        }
        let ci = 0;
        while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
            let k1 = v2_mr8();
            let k2 = v2_mr8();
            let w = v2_mr8();
            v2x_load_dir(x, ci, k1, k2, w & 0xFFFFFFFF, w >> 32);
            ci = ci + 1;
        }
        x = x + 1;
    }
    let own = bufaddr(v2_key2);
    let t = 0;
    while t < ntr && t < V2_TCAP fuel V2_TCAP {
        v2_mr32(own);
        let d = v2_mr8();
        let kind = v2_mr8();
        let ttn = v2_mr8();
        if d > V2_DMAX || kind > 1 {
            return 2;
        }
        if (t == 0 && kind != 1) || (t != 0 && kind != 0) {
            return 2;
        }
        let t2 = v2_trie_new(own, kind, d);
        if ttn != pf_r64(v2_trp(t2), V2_TRE, 64) {
            return 2;
        }
        let j = 0;
        while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
            let w2 = v2_mr8();
            let e = v2_ttp(t2, j);
            pf_w32(e, 16, 0, w2 & 0xFFFFFFFF);
            pf_w32(e, 16, 4, w2 >> 32);
            pf_w64(e, 16, 8, 0);
            j = j + 1;
        }
        t = t + 1;
    }
    let c = 0;
    while c < ncd && c < V2_CCAP fuel V2_CCAP {
        let ce = v2_cdp(c);
        v2_mr32(ce);
        pf_w64(ce, V2_CE, 32, v2_mr8());
        pf_w64(ce, V2_CE, 40, v2_mr8());
        c = c + 1;
    }
    v2_ncd = ncd;
    let p = 0;
    if v2_cp == 0 {
        exit(V2_HALT);
    }
    while p < ncp && p < V2_CPCAP fuel V2_CPCAP {
        pf_w64(v2_cp, V2_CPB, p * 8, v2_mr8());
        p = p + 1;
    }
    v2_cphw = ncp;
    let m = 0;
    while m < 256 fuel 32 {
        pf_w64(bufaddr(v2_metab), 256, m, v2_mr8());
        m = m + 8;
    }
    if v2_bad != 0 || v2_mrp != v2_mbn {
        return 2;
    }
    return 0;
}

// The index chunks the meta names, read and checked.
fn v2_load_index() -> u64 {
    let x = 0;
    while x < 2 fuel 2 {
        let nc = v2x_nchunks(x);
        let ci = 0;
        while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
            let d = v2x_de(x, ci);
            let pg = v2_pgb(4);
            if v2_pget(pf_r32(d, V2X_DE, 24), pf_r32(d, V2X_DE, 28), PageKind.Ix, pg) == 0 {
                return 2;
            }
            if v2x_load_chunk(x, ci, pg) != 0 {
                v2_corrupt(2);
                return 2;
            }
            ci = ci + 1;
        }
        x = x + 1;
    }
    return 0;
}

// The index chunks and TT pages the meta names, read and checked; the
// summaries above each trie's buckets rebuilt.
fn v2_load_pages() -> u64 {
    let rc = v2_load_index();
    if rc != 0 {
        return rc;
    }
    let t = 0;
    while t < v2_ntr && t < V2_TCAP fuel V2_TCAP {
        let r = v2_trp(t);
        let d2 = v2_tr_d(r);
        if d2 >= 1 {
            let ttn = pf_r64(r, V2_TRE, 64);
            let nb = v2_p16(d2);
            let j = 0;
            while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
                let e = v2_ttp(t, j);
                let pg2 = v2_pgb(4);
                if v2_pget(pf_r32(e, 16, 0), pf_r32(e, 16, 4), PageKind.Tt, pg2) == 0 {
                    return 2;
                }
                let i = 0;
                let b0 = j * V2_TPP;
                while i < V2_TPP && b0 + i < nb fuel V2_TPP {
                    if v2_tt_dec(t, d2, b0 + i, mpt_sl(pg2, 4096, PF_HDR + i * V2_TE, V2_TE)) != 0 {
                        return 2;
                    }
                    i = i + 1;
                }
                j = j + 1;
            }
            v2_fix_up(t);
        }
        t = t + 1;
    }
    return v2_bad;
}

// Page pid marked used in the free map: 0, or 1 when it is out of range or
// named twice (corrupt).
fn v2_mark(pid: u64) -> u64 {
    if pid >= v2_np || pid >= 8 * V2_PSET || v2_pset == 0 {
        return 1;
    }
    let b = load8(v2_pset + pid / 8);
    if (b >> (pid % 8)) & 1 != 0 {
        return 1;
    }
    store8(v2_pset + pid / 8, b | (1 << (pid % 8)));
    return 0;
}

// The free list: every page in [2, v2_np) that the open superblock does not
// name (lowest ids first out).
fn v2_free_map() -> u64 {
    if v2_np > 8 * V2_PSET || v2_pset == 0 {
        return 2;
    }
    pf_zero(v2_pset, V2_PSET);
    let bad = 0;
    bad = bad | v2_mark(0) | v2_mark(1);
    let q = 0;
    if v2_mpl == 0 || v2_cp == 0 {
        exit(V2_HALT);
    }
    while q < v2_nmpl && q < 1048576 fuel 1048576 {
        bad = bad | v2_mark(pf_r32(v2_mpl, 4194304, 4 * q));
        q = q + 1;
    }
    let x = 0;
    while x < 2 fuel 2 {
        let nc = v2x_nchunks(x);
        let ci = 0;
        while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
            let d = v2x_de(x, ci);
            bad = bad | v2_mark(pf_r32(d, V2X_DE, 24));
            let pg = v2x_cpage(x, ci);
            let n = v2x_dn(d);
            let i = 0;
            while i < n && i < V2X_ICAP fuel V2X_ICAP {
                bad = bad | v2_mark(v2x_pid(v2x_ent(pg, i)));
                i = i + 1;
            }
            ci = ci + 1;
        }
        x = x + 1;
    }
    let t = 0;
    while t < v2_ntr && t < V2_TCAP fuel V2_TCAP {
        let r = v2_trp(t);
        let ttn = pf_r64(r, V2_TRE, 64);
        let j = 0;
        while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
            bad = bad | v2_mark(pf_r32(v2_ttp(t, j), 16, 0));
            j = j + 1;
        }
        t = t + 1;
    }
    let p = 0;
    while p < v2_cphw && p < V2_CPCAP fuel V2_CPCAP {
        bad = bad | v2_mark(pf_r64(v2_cp, V2_CPB, p * 8) & 0xFFFFFFFF);
        p = p + 1;
    }
    if bad != 0 {
        v2_corrupt(2);
        return 2;
    }
    v2_nfl = 0;
    let k = v2_np;
    let it = 0;
    while k > 2 && it < 67108864 fuel 67108864 {
        it = it + 1;
        k = k - 1;
        if (pf_r8(v2_pset, V2_PSET, k / 8) >> (k % 8)) & 1 == 0 {
            if v2_nfl >= V2_FLCAP {
                return 2;
            }
            v2_plw(0, v2_nfl, k);
            v2_nfl = v2_nfl + 1;
        }
    }
    return 0;
}

// Open the datadir at path: the newest valid superblock, its meta chain,
// index and TT pages, checked; the account trie's root against the
// superblock's. 0, 4 the newest commit damaged, 6, 7.
@span(path, 4096) fn v2_open(path: u64) -> u64 {
    v2_setup();
    if v2_isopen == 1 {
        return 6;
    }
    let rc = v2d_open(path, 0);
    if rc == 1 {
        v2d_close();
        return 7;
    }
    if rc > 1 {
        return rc;
    }
    // the delta layers' shared regions, before anything forks
    v2l_init();
    v2_reset();
    let s0 = v2_pgb(5);
    let s1 = v2_pgb(6);
    let ok0 = 0;
    let ok1 = 0;
    if v2d_read(0, s0, 4096) == 0 {
        ok0 = v2_sb_ok(s0);
    }
    if v2d_read(4096, s1, 4096) == 0 {
        ok1 = v2_sb_ok(s1);
    }
    if ok0 == 0 && ok1 == 0 {
        v2d_close();
        return 7;
    }
    let si = 5;
    if ok1 == 1 && (ok0 == 0 || pf_r64(s1, 4096, 16) > pf_r64(s0, 4096, 16)) {
        si = 6;
    }
    let sb = v2_pgb(si);
    if pf_r64(sb, 4096, 112) != 0 {
        v2d_close();
        return 5;
    }
    v2_importing = 0;
    v2_gen = pf_r64(sb, 4096, 16);
    v2_blk = pf_r64(sb, 4096, 24);
    v2_wal_lw = pf_r64(sb, 4096, 120);
    v2_wal_seq = pf_r64(sb, 4096, 128);
    v2_wal_id = pf_r64(sb, 4096, 136);
    rlp_copy_from(bufaddr(v2_root_c), 32, 0, sb, 4096, 32, 32);
    let rc2 = v2_load(sb);
    if rc2 == 0 {
        rc2 = v2_load_pages();
    }
    if rc2 == 0 {
        rc2 = v2_free_map();
    }
    if rc2 != 0 {
        v2_reset();
        v2d_close();
        // the superblock is whole, so its pages were durable: damaged since
        return 4;
    }
    v2_isopen = 1;
    // the account trie's root must be the superblock's
    let root = bufaddr(v2_val);
    v2_root_pending(root);
    v2_undo();
    v2_undo_on = 0;
    v2_pending = 0;
    if v2_eq32(root, bufaddr(v2_root_c)) == 0 || v2_bad != 0 {
        v2_corrupt(2);
        v2_isopen = 0;
        v2_reset();
        v2d_close();
        return 4;
    }
    return 0;
}

// --- a reader ---------------------------------------------------------------------
// A process forked from the node that only reads (store/v2_merge.tl
// v2e_advance; node/state_disk2_rd.tl; docs/DISK_NODE.md 9.6). Its pins
// hold the pages and delta layers of its view, but a pin can land just
// after the node freed a page, so corruption is soft in it (v2_bad, no
// exit) and the read runs again after another advance.

@total fn v2_rd_on() -> u64 {
    v2_soft = 1;
    v2_bad = 0;
    return 0;
}

// A reader that never roots (node/state_disk2_rd.tl: the split mempool
// process, TL_PAR's workers): its reads go through the index, the pages and
// the delta layers, never the tries (v2_account, v2_slot, v2_code), so an
// advance to a new generation loads only the index chunks (v2_load_index),
// not every TT page (an open's second's worth on a 10 GB store). Its tries
// are left empty: it must not root, export or merge.
var v2_rd_idx: u64;

@total fn v2_rd_index_only() -> u64 {
    v2_rd_idx = 1;
    return 0;
}

@total fn v2_rd_clear() -> u64 {
    v2_bad = 0;
    return 0;
}

@total fn v2_rd_bad() -> u64 {
    return v2_bad;
}

// --- the shared index (TL_V2_SHX, node/state_disk3_stx.tl) ------------------------
// A reader's advance to a new generation reloads both indexes (v2_rd_load:
// every chunk page read, checked and copied), on disk3's validator thread
// at a block's begin. The owner (disk3's stager) loads the same chunks at
// its adoption (store/v2_merge.tl v2m_parse), so it publishes them:
// v2sx_publish copies its directory and chunk buffers into a bank of
// shared memory mapped before the fork (v2sx_map), and a reader whose view
// moves to that generation points v2x_dir and v2x_cb at the bank
// (v2sx_install) instead of loading, after checking each directory record
// (both keys, page id and checksum) against the meta chain it parsed
// itself. Three banks (V2SX_NB). A bank is written again only when its generation is
// below every pinned reader's (v2e_min), the rule retired pages follow: a
// reader pins the generation it moves to before it installs a bank, a
// process forked by a reader inherits its pointers with a slot the node
// reserved at its generation or older, pins only grow, and a bank is
// written whole before its state word names it (x86 TSO keeps the stores'
// order), so no process reads a bank while it is written. A reader whose
// generation has no bank (the owner skipped it: no bank was free) loads as
// before. The header: bank b at 64 b: state (generation + 1 once written, 0
// while written or never), the two indexes' chunks, buffers; at 512
// published, 520 skipped, 528 the newest generation handled + 1 (published
// or skipped), 536 the owner's ns copying (its caller's count).
const V2SX_HB = 4096;
const V2SX_BB = 4395630592;      // a bank: V2X_DIRB + V2X_CBB
var v2sx_h: u64;                 // the header (0: off)
var v2sx_b0: u64;                // the banks (V2SX_BB each)
var v2sx_b1: u64;
var v2sx_b2: u64;
const V2SX_NB = 3;
var v2sx_pg: [u64; 3];           // the owner: each bank's generation (V2_NONE: none)
var v2sx_pdir: u64;              // this process's own directory and buffers (v2x_init's)
var v2sx_pcb: u64;
var v2sx_in: u64;                // 1: v2x_dir and v2x_cb are a bank's
var v2sx_ninst: u64;             // a reader's installs, loads without a bank, banks refused
var v2sx_nfall: u64;
var v2sx_nbad: u64;
var v2sx_nsr: u64;               // a reader's ns in v2_rd_load: reset and superblock, meta chain, indexes
var v2sx_nsm: u64;
var v2sx_nsi: u64;
// tests (TL_V2SX_CAN): 1 the owner publishes the slot index's last
// directory record with its page id off by one (readers refuse the bank),
// 2 every chunk entry's page id off by one and readers install banks
// without the directory check (their reads meet wrong pages), 3 a
// reader that refused banks (v2sx_refuse) installs them all the same
var v2sx_canary: u64;
var v2sx_nobank: u64;            // 1: this reader installs no bank (v2sx_refuse)

// The header and both banks mapped (before the owner forks; v2x_init
// done): 0, or 1 when the index is not set up.
fn v2sx_map() -> u64 {
    if v2sx_h != 0 {
        return 0;
    }
    if v2x_dir == 0 || v2x_cb == 0 {
        return 1;
    }
    v2sx_pdir = v2x_dir;
    v2sx_pcb = v2x_cb;
    v2sx_b0 = v2l_shm(V2SX_BB);
    v2sx_b1 = v2l_shm(V2SX_BB);
    v2sx_b2 = v2l_shm(V2SX_BB);
    v2sx_pg[0] = V2_NONE;
    v2sx_pg[1] = V2_NONE;
    v2sx_pg[2] = V2_NONE;
    v2sx_h = v2l_shm(V2SX_HB);
    return 0;
}

@total fn v2sx_on() -> u64 {
    if v2sx_h != 0 {
        return 1;
    }
    return 0;
}

fn v2sx_hr(i: u64) -> u64 {
    if v2sx_h == 0 || i > V2SX_HB - 8 {
        return 0;
    }
    return pf_r64(v2sx_h, V2SX_HB, i);
}

fn v2sx_hw(i: u64, v: u64) -> u64 {
    if v2sx_h == 0 || i > V2SX_HB - 8 {
        return 0;
    }
    return pf_w64(v2sx_h, V2SX_HB, i, v);
}

// Bank b (halts unless mapped).
@span(return, V2SX_BB) fn v2sx_bank(b: u64) -> u64 {
    if b == 1 && v2sx_b1 != 0 {
        return mpt_sl(v2sx_b1, V2SX_BB, 0, V2SX_BB);
    }
    if b == 2 && v2sx_b2 != 0 {
        return mpt_sl(v2sx_b2, V2SX_BB, 0, V2SX_BB);
    }
    if b != 0 || v2sx_b0 == 0 {
        exit(V2X_HALT);
    }
    return mpt_sl(v2sx_b0, V2SX_BB, 0, V2SX_BB);
}

// Bank b's directory record ci of index x, and its buffer k.
@span(return, V2X_DE) fn v2sx_de(b: u64, x: u64, ci: u64) -> u64 {
    if b >= V2SX_NB || x > 1 || ci >= V2X_DCAP {
        exit(V2X_HALT);
    }
    return mpt_sl(v2sx_bank(b), V2SX_BB, (x * V2X_DCAP + ci) * V2X_DE, V2X_DE);
}

@span(return, 4096) fn v2sx_buf(b: u64, k: u64) -> u64 {
    if b >= V2SX_NB || k >= V2X_CBCAP {
        exit(V2X_HALT);
    }
    return mpt_sl(v2sx_bank(b), V2SX_BB, V2X_DIRB + k * 4096, 4096);
}

// The newest generation the owner handled, + 1 (0: none).
fn v2sx_handled() -> u64 {
    return v2sx_hr(528);
}

// 1 when the owner may write bank i: it holds no generation, or one below
// m (every pinned reader's).
fn v2sx_free(i: u64, m: u64) -> u64 {
    if i >= V2SX_NB {
        return 0;
    }
    let pg = v2sx_pg[i];
    if pg == V2_NONE || pg < m {
        return 1;
    }
    return 0;
}

// The owner, after an adoption (v2_gen the adopted generation; m every
// pinned reader's generation and v2_gen's least, store/v2_merge.tl
// v2e_min): its index copied into a bank whose generation is below m, or
// the generation skipped. 1 when it published.
fn v2sx_publish(m: u64) -> u64 {
    if v2sx_h == 0 || v2sx_hr(528) == wadd(v2_gen, 1) {
        return 0;
    }
    let g = v2_gen;
    // the oldest free bank (one never written first)
    let b = V2SX_NB;
    let i = 0;
    while i < V2SX_NB fuel V2SX_NB {
        if v2sx_free(i, m) == 1 {
            if b >= V2SX_NB {
                b = i;
            } else if v2sx_pg[b] != V2_NONE && (v2sx_pg[i] == V2_NONE || v2sx_pg[i] < v2sx_pg[b]) {
                b = i;
            }
        }
        i = i + 1;
    }
    if b >= V2SX_NB {
        v2sx_hw(520, wadd(v2sx_hr(520), 1));
        v2sx_hw(528, wadd(g, 1));
        return 0;
    }
    v2sx_hw(64 * b, 0);
    v2sx_pg[b] = V2_NONE;
    let k = 0;
    let x = 0;
    while x < 2 fuel 2 {
        let nc = v2x_nchunks(x);
        let ci = 0;
        while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
            let s = v2x_de(x, ci);
            let d = v2sx_de(b, x, ci);
            rlp_copy_from(d, V2X_DE, 0, s, V2X_DE, 0, V2X_DE);
            rlp_copy_from(v2sx_buf(b, k), 4096, 0, v2x_buf(pf_r64(s, V2X_DE, 16)), 4096, 0, 4096);
            pf_w64(d, V2X_DE, 16, k);
            if v2sx_canary == 1 && x == 1 && wadd(ci, 1) == nc {
                pf_w32(d, V2X_DE, 24, pf_r32(d, V2X_DE, 24) ^ 1);
            }
            if v2sx_canary == 2 {
                v2sx_can2(v2sx_buf(b, k), pf_r32(d, V2X_DE, 32));
            }
            k = wadd(k, 1);
            ci = ci + 1;
        }
        x = x + 1;
    }
    v2sx_hw(64 * b + 8, v2x_nchunks(0));
    v2sx_hw(64 * b + 16, v2x_nchunks(1));
    v2sx_hw(64 * b + 24, k);
    v2sx_hw(64 * b, wadd(g, 1));
    v2sx_pg[b] = g;
    v2sx_hw(512, wadd(v2sx_hr(512), 1));
    v2sx_hw(528, wadd(g, 1));
    return 1;
}

// Canary 2: each of a bank chunk's n entries names the next page.
@span(pg, 4096) fn v2sx_can2(pg: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < V2X_ICAP fuel V2X_ICAP {
        let e = v2x_ent(pg, i);
        pf_w32(e, V2X_IE, 16, wadd(pf_r32(e, V2X_IE, 16), 1) & 0xFFFFFFFF);
        i = i + 1;
    }
    return 0;
}

// A reader, before it loads a generation: its own directory and buffers
// back (the meta chain's directory records go there).
fn v2sx_own() -> u64 {
    if v2sx_in == 1 && v2sx_pdir != 0 && v2sx_pcb != 0 {
        v2x_dir = mpt_sl(v2sx_pdir, V2X_DIRB, 0, V2X_DIRB);
        v2x_cb = mpt_sl(v2sx_pcb, V2X_CBB, 0, V2X_CBB);
        v2sx_in = 0;
    }
    return 0;
}

// A reader that from here on installs no bank: every generation it moves
// to loads into its own directory and buffers (node/state_disk3_rd.tl's
// mempool process with TL_D3R_SXOWN=1, whose slot the owner leaves out of
// the bank rule). 1 when its index is a bank's now: it must move its view
// again (a load) before it reads.
fn v2sx_refuse() -> u64 {
    v2sx_nobank = 1;
    return v2sx_in;
}

// 1 while this process's index is a bank's.
@total fn v2sx_inbank() -> u64 {
    return v2sx_in;
}

// A reader that parsed generation g's meta chain (its directory records in
// its own v2x_dir): g's bank installed. 0, or 1 when there is none or it
// does not match (the reader loads the chunks itself).
fn v2sx_install(g: u64) -> u64 {
    if v2sx_h == 0 || v2sx_pdir == 0 || v2x_dir != v2sx_pdir {
        return 1;
    }
    if v2sx_nobank == 1 && v2sx_canary != 3 {
        v2sx_nfall = wadd(v2sx_nfall, 1);
        return 1;
    }
    let b = V2SX_NB;
    let i = 0;
    while i < V2SX_NB fuel V2SX_NB {
        if v2sx_hr(64 * i) == wadd(g, 1) {
            b = i;
        }
        i = i + 1;
    }
    if b >= V2SX_NB {
        v2sx_nfall = wadd(v2sx_nfall, 1);
        return 1;
    }
    let nb = v2sx_hr(64 * b + 24);
    if v2sx_hr(64 * b + 8) != v2x_nchunks(0) || v2sx_hr(64 * b + 16) != v2x_nchunks(1) || nb > V2X_CBCAP {
        v2sx_nbad = wadd(v2sx_nbad, 1);
        return 1;
    }
    let x = 0;
    while x < 2 && v2sx_canary != 2 fuel 2 {
        let nc = v2x_nchunks(x);
        let ci = 0;
        while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
            let s = v2x_de(x, ci);
            let d = v2sx_de(b, x, ci);
            if pf_r64(s, V2X_DE, 0) != pf_r64(d, V2X_DE, 0) || pf_r64(s, V2X_DE, 8) != pf_r64(d, V2X_DE, 8) || pf_r64(s, V2X_DE, 24) != pf_r64(d, V2X_DE, 24) || pf_r32(d, V2X_DE, 32) == 0 {
                v2sx_nbad = wadd(v2sx_nbad, 1);
                return 1;
            }
            ci = ci + 1;
        }
        x = x + 1;
    }
    let p = v2sx_bank(b);
    v2x_cbhw = nb;
    v2x_nfree = 0;
    v2x_dir = mpt_sl(p, V2SX_BB, 0, V2X_DIRB);
    v2x_cb = mpt_sl(p, V2SX_BB, V2X_DIRB, V2X_CBB);
    v2sx_in = 1;
    v2sx_ninst = wadd(v2sx_ninst, 1);
    return 0;
}

// 1 when a reader may move its view to the newest published one now: the
// shared index off, or the owner handled the view's generation (its bank
// published or skipped).
fn v2sx_view_ready() -> u64 {
    if v2sx_h == 0 {
        return 1;
    }
    let s = v2l_view_seq();
    let g = v2l_view_word(1);
    if (s & 1) == 1 || v2l_view_seq() != s {
        return 0;
    }
    if v2sx_hr(528) >= wadd(g, 1) {
        return 1;
    }
    return 0;
}

// Counters: 0 installs, 1 loads without a bank, 2 banks refused (this
// process); 4 published, 5 skipped, 6 the owner's us copying (shared); 7,
// 8, 9 this reader's us in v2_rd_load's reset and superblock, meta chain
// and indexes.
fn v2sx_stat(i: u64) -> u64 {
    if i == 0 {
        return v2sx_ninst;
    }
    if i == 1 {
        return v2sx_nfall;
    }
    if i == 2 {
        return v2sx_nbad;
    }
    if i == 4 {
        return v2sx_hr(512);
    }
    if i == 7 {
        return v2sx_nsr / 1000;
    }
    if i == 8 {
        return v2sx_nsm / 1000;
    }
    if i == 9 {
        return v2sx_nsi / 1000;
    }
    if i == 5 {
        return v2sx_hr(520);
    }
    return v2sx_hr(536) / 1000;
}

// The view moved to superblock generation g (the one the node adopted:
// store/v2_merge.tl v2e_advance): its index, meta chain, codes and tries,
// every layer and the page cache dropped. Corruption is soft while it
// loads (a page the node freed since). 0, or 4 when the superblock slot
// holds another generation by now or a page read back wrong.
fn v2_rd_load(g: u64) -> u64 {
    let t0 = v2r_ns();
    let sb = v2_pgb(5);
    if v2d_read((g % 2) * 4096, sb, 4096) != 0 || v2_sb_ok(sb) == 0 || pf_r64(sb, 4096, 16) != g {
        return 4;
    }
    let ss = v2_soft;
    let wid = v2_wal_id;
    v2sx_own();
    v2_reset();
    v2_soft = 1;
    v2_wal_id = wid;
    v2_gen = g;
    v2_blk = pf_r64(sb, 4096, 24);
    rlp_copy_from(bufaddr(v2_root_c), 32, 0, sb, 4096, 32, 32);
    let t1 = v2r_ns();
    let rc = v2_load(sb);
    let t2 = v2r_ns();
    if rc == 0 && v2_rd_idx == 1 {
        // the owner's published index when it has this generation's
        if v2sx_install(g) != 0 {
            rc = v2_load_index();
        }
    } else if rc == 0 {
        rc = v2_load_pages();
    }
    let t3 = v2r_ns();
    v2sx_nsr = wadd(v2sx_nsr, wsub(t1, t0));
    v2sx_nsm = wadd(v2sx_nsm, wsub(t2, t1));
    v2sx_nsi = wadd(v2sx_nsi, wsub(t3, t2));
    let bad = v2_bad;
    v2_bad = 0;
    v2_soft = ss;
    if rc != 0 || bad != 0 {
        return 4;
    }
    return 0;
}

fn v2_close() -> u64 {
    if v2_isopen == 0 {
        return 0;
    }
    // the root workers hold the datadir's fd (and its flock); nothing
    // planned ahead holds past the close
    v2r_stop();
    v2r_ah_drop();
    v2_abort();
    v2d_close();
    v2_isopen = 0;
    return 0;
}

// Counters for the drivers: pages read and written, branches hashed, pages
// in the file and on the free list, tries, corruption.
@total fn v2_stat(i: u64) -> u64 {
    if i == 0 {
        return v2_reads;
    }
    if i == 1 {
        return v2_writes;
    }
    if i == 2 {
        return v2_rehash;
    }
    if i == 3 {
        return v2_np;
    }
    if i == 4 {
        return v2_nfl;
    }
    if i == 5 {
        return v2_ntr;
    }
    return v2_bad;
}

unitless v2_root_ver "the staging version (v2_stage_ver) the pending root was made at, not a root";
