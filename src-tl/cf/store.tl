// cf/store.tl: tempoflare's state store (STATE_FILES=cf; TEMPOFLARE.md,
// "The state store"). The node's state as rows of the Durable Object's
// SQLite, through the host ABI's pg_get / pg_put / pg_del / pg_sync (the
// world cf: cf/pg_sim.tl on x86, the host's imports on wasm), behind
// caches of fixed size (cf/store_cfg.tl). Prefix cs_.
//
// datadir v2's design (docs/DISK_NODE.md, docs/engine/disk3.md) on a
// transactional key-value device: the device commits a step's writes at
// once (pg_sync), so there is no WAL, superblock or page checksum; what
// stays is the split between flat tables, read by execution in one get,
// and the trie, kept only for the incremental state root.
//
// Tables (the pg_* table numbers):
//   1 A  keccak(addr) -> nonce 8 | balance 32 | code hash 32 | TIP-1108
//        commitment 32 | storage root 32 | incarnation 8 | nonzero slots 8
//   2 S  keccak(addr) | incarnation (4, big-endian) | keccak(slot) -> the
//        value, big-endian without leading zeros (absent: zero)
//   3 C  code hash -> code
//   4 N  trie rows: trie id (36: keccak(addr) | incarnation, or 36 zeros
//        for the account trie) | path length (1) | path nibbles packed ->
//        a branch row: the extension above the branch, the branch's own
//        reference, and per child its kind and reference (a leaf child
//        also its whole key), or at the root of a one-leaf trie a leaf row
//   5 M  "head" -> state root 32 | block number 8 | next incarnation 8
// An account's incarnation is fresh (a global counter) every time it is
// created, so a destroy is O(1): its old slots and trie rows are never
// read again (their rows stay as garbage). The nonzero-slot count makes
// has_storage exact without a scan, and a read of a slot of an account
// with none costs no device read.
//
// A block: reads go to the caches, a miss to the device; writes go to
// the cache entries, pinned (never evicted) until the commit, each change
// undoable by the journal (state_checkpoint / state_revert). state_root
// sorts the block's slots by owner and hashed slot and its accounts by
// hashed address, and walks each trie once with all its changes
// (cs_upd): only rows on changed paths are read, every changed row is
// written through to the device (pg_put, inside the step's transaction).
// The commit writes the flat rows and the head row and calls pg_sync.
// A block aborted after its root wrote rows (cs_taint) leaves the
// device's transaction holding them: the store is poisoned and the next
// write halts (the host's transaction is dropped with the isolate; the
// follower aborts only a bad block, after which it stops).

@deterministic;
@trusted("the store's raw cache, journal, frame and row buffers: every address is an entry index below its table's size times the entry size (cs_ae, cs_se, cs_ne, cs_fr halt otherwise), and lengths are the rows' own, checked against CS_ROWCAP; covered by tests/cf_store/run.sh's DST against store/mpt_mem.tl");

const CS_TA = 1;
const CS_TS = 2;
const CS_TC = 3;
const CS_TN = 4;
const CS_TM = 5;
const CS_NONE = 18446744073709551615;

// account entry (CS_AE bytes)
const CS_AE = 240;
const A_ADDR = 0;
const A_HK = 24;
const A_NONCE = 56;            // the device record: 56 .. 208
const A_BAL = 64;
const A_CH = 96;
const A_CC = 128;
const A_SR = 160;
const A_INC = 192;
const A_NS = 200;
const A_FL = 208;
const A_INC0 = 216;            // the incarnation as committed (a diff's wipe bit)
const A_JM = 224;              // the journal position + 1 of its last record (0: none)
const A_REC = 152;
const AF_V = 1;
const AF_E = 2;
const AF_D = 4;
const AF_R = 8;
const AF_S = 16;

// slot entry (CS_SE bytes)
const CS_SE = 128;
const S_ADDR = 0;
const S_SLOT = 24;
const S_HS = 56;
const S_VAL = 88;
const S_INC = 120;
const S_FL = 124;
const SF_V = 1;
const SF_D = 2;
const SF_R = 4;
const SF_H = 8;

// trie row cache entry (CS_NE bytes)
const CS_NE = 1240;
const CS_ROWCAP = 1160;
const N_META = 0;              // key length | value length << 8 | flags << 32
const N_KEY = 8;
const N_VAL = 80;
const NF_V = 4294967296;
const NF_ABS = 8589934592;
const NF_R = 17179869184;

// code cache
const CS_CSLOT = 32768;
const CS_CBIG = 1048576;

// trie frames
const CS_FN = 72;
const FR_D = 0;
const FR_E = 8;
const FR_X = 16;
const FR_BL = 80;
const FR_B = 88;
const FR_K = 120;
const FR_RL = 136;
const FR_R = 152;
const FR_LK = 664;
const FR_VS = 1176;
const FRSZ = 1304;
const VS_NONE = 0;
const VS_DEV = 1;

// the victim scans' bounds (two passes of a set)
const CS_AW2 = CS_AWAY * 2;
const CS_SW2 = CS_SWAY * 2;
const CS_NW2 = CS_NWAY * 2;
const CS_CW2 = CS_CWAY * 2;

// errors (exit codes)
const CS_E_AFULL = 170;        // an account set is all pinned
const CS_E_SFULL = 171;
const CS_E_DA = 172;           // a block writes more than CS_DA accounts
const CS_E_DS = 173;
const CS_E_JR = 174;           // the journal is full
const CS_E_TRIE = 175;         // a row the trie needs is missing or malformed
const CS_E_ROW = 176;          // a row longer than CS_ROWCAP
const CS_E_FRAME = 177;
const CS_E_DEV = 178;          // a device value of the wrong size
const CS_E_POISON = 179;       // a write after an abort that left rows in the transaction
const CS_E_SYNC = 180;         // pg_sync failed
const CS_E_CODE = 181;         // a code longer than CS_CBIG
const CS_E_REV = 182;          // a revert to a checkpoint past the journal

var cs_ready: u64;
var cs_atag: [u64; CS_AN];
var cs_ar: [u8; CS_AB];
var cs_stag: [u64; CS_SN];
var cs_sr: [u8; CS_SB];
var cs_ntag: [u64; CS_NN];
var cs_nr: [u8; CS_NB];
var cs_ctag: [u64; CS_CN];
var cs_clen: [u64; CS_CN];
var cs_cref: [u64; CS_CN];
var cs_chash: [u8; CS_CHB];
var cs_cbytes: [u8; CS_CBB];
var cs_cbig: [u8; CS_CBIG];
var cs_jr: [u8; CS_JRB];
var cs_jn: u64;
var cs_dal: [u64; CS_DA];
@capacity(CS_DA, fatal) var cs_dan: u64;
var cs_dsl: [u64; CS_DS];
@capacity(CS_DS, fatal) var cs_dsn: u64;
var cs_srt: [u64; CS_DS];
var cs_srt2: [u64; CS_DS];
var cs_chk: [u64; CS_DS];      // the trie's changes: key addresses
var cs_chs: [u64; CS_DS];      // and their entries
var cs_ll: [u64; CS_LLN];      // the build's leaves: key address, value source
var cs_llp: u64;
var cs_frames: [u8; 93888];    // CS_FN * FRSZ
var cs_path: [u8; 72];
var cs_xs: [u8; 72];
var cs_tid: [u8; 40];          // the trie being updated: keccak(addr) | incarnation (4), zeros for the account trie
var cs_tkind: u64;             // 1 accounts, 2 a storage trie
var cs_kb: [u8; 128];          // a row key
var cs_kb2: [u8; 128];
var cs_rowb: [u8; 1280];       // a row's bytes
var cs_eb: [u8; 2048];         // a node's RLP
var cs_vb: [u8; 512];          // a leaf's value item
var cs_tb: [u8; 512];          // scratch
var cs_rk: u64;                // the last update's result: 0 empty, 1 leaf, 2 node, 3 unchanged
var cs_rkey: u64;              // a leaf result's key address
var cs_rvs: u64;
var cs_rrl: u64;
var cs_rr: [u8; 40];
var cs_mref: [u8; 40];
var cs_rootkey: [u8; 32];
var cs_rootref: [u8; 40];
var cs_kempty: [u8; 32];       // keccak("")
var cs_eroot: [u8; 32];        // the empty trie's root
var cs_zero: [u8; 64];
var cs_head_root: [u8; 32];
var cs_head_num: u64;
var cs_root: [u8; 32];         // the root of the state now, when cs_rooted
var cs_rooted: u64;
var cs_inc: u64;               // the next incarnation
var cs_inc_c: u64;             // as committed
var cs_inblk: u64;
var cs_num: u64;
var cs_taint: u64;             // rows written since the last commit
var cs_poison: u64;
var cs_nosync: u64;            // 1: cs_commit leaves pg_sync to the caller (the wasm step machine, one sync per step)
var cs_sync_soft: u64;         // 1: a failed pg_sync returns 1 from cs_commit (the DST's dying device) instead of halting
var cs_st: [u64; 40];          // counters (cs_stat)
// The DST's seeded bugs (drivers/cf_store_dst.tl sets it; 0 in every node
// build): 1 a commit drops its first slot row, 2 every 5th trie row never
// reaches the device, 3 a revert keeps the nonzero-slot count, 4 a leaf
// moved up keeps its old reference, 5 an abort keeps the block's slot
// entries, 6 an account made again keeps its old incarnation. tests/cf_store/run.sh must
// catch every one.
var cs_canary: u64;
var cs_can_n: u64;

// ---- counters ----
// 0 account hits, 1 account misses, 2 slot hits, 3 slot misses (device reads),
// 4 slot reads answered by an empty storage, 5 row hits, 6 row misses,
// 7 rows written, 8 rows deleted, 9 row bytes written, 10 rows unchanged
// (skipped), 11 commits, 12 accounts written, 13 slots written, 14 slots
// deleted, 15 flat bytes written, 16 tries updated, 17 code hits, 18 code
// misses, 19 roots, 20 leaf values read from the device (moved leaves),
// 21 evictions (accounts), 22 evictions (slots), 23 evictions (rows)
@total fn cs_stat(i: u64) -> u64 {
    if i < 40 {
        return cs_st[i];
    }
    return 0;
}
fn cs_inc_st(i: u64, n: u64) -> u64 {
    cs_st[i] = wadd(cs_st[i], n);
    return 0;
}

@halts("halt primitive: stops the process") fn cs_die(code: u64) -> ! {
    exit(code);
    return 0;
}

// ---- bytes ----

fn cs_cpy(d: u64, s: u64, n: u64) -> u64 {
    if d == s {
        return 0;
    }
    let i = 0;
    while i + 8 <= n fuel 1048576 {
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    while i < n fuel 8 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

fn cs_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

fn cs_eq32(a: u64, b: u64) -> u64 {
    return ((load64(a) ^ load64(b)) | (load64(a + 8) ^ load64(b + 8)) | (load64(a + 16) ^ load64(b + 16)) | (load64(a + 24) ^ load64(b + 24))) == 0;
}

fn cs_eq20(a: u64, b: u64) -> u64 {
    return ((load64(a) ^ load64(b)) | (load64(a + 8) ^ load64(b + 8)) | (load32(a + 16) ^ load32(b + 16))) == 0;
}

fn cs_z32(a: u64) -> u64 {
    return (load64(a) | load64(a + 8) | load64(a + 16) | load64(a + 24)) == 0;
}

fn cs_zero_n(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        store8(p + i, 0);
        i = i + 1;
    }
    return 0;
}

fn cs_eqn(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i + 8 <= n fuel 1048576 {
        if load64(a + i) != load64(b + i) {
            return 0;
        }
        i = i + 8;
    }
    while i < n fuel 8 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// a < b: 0, equal: 1, a > b: 2 (n bytes, big-endian order)
fn cs_cmpn(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i + 8 <= n fuel 64 {
        let x = bswap(load64(a + i));
        let y = bswap(load64(b + i));
        if x != y {
            if x < y {
                return 0;
            }
            return 2;
        }
        i = i + 8;
    }
    while i < n fuel 8 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x != y {
            if x < y {
                return 0;
            }
            return 2;
        }
        i = i + 1;
    }
    return 1;
}

fn cs_mix(h: u64) -> u64 {
    let x = h ^ (h >> 33);
    x = wmul(x, 0xff51afd7ed558ccd);
    x = x ^ (x >> 33);
    x = wmul(x, 0xc4ceb9fe1a85ec53);
    return x ^ (x >> 33);
}

fn cs_h20(a: u64) -> u64 {
    let h = wmul(load64(a) ^ 0x9e3779b97f4a7c15, 0xbf58476d1ce4e5b9);
    h = wmul(h ^ load64(a + 8), 0x94d049bb133111eb);
    h = wmul(h ^ load32(a + 16), 0xbf58476d1ce4e5b9);
    return cs_mix(h);
}

fn cs_h52(a: u64, s: u64) -> u64 {
    let h = cs_h20(a);
    h = wmul(h ^ load64(s), 0x94d049bb133111eb);
    h = wmul(h ^ load64(s + 8), 0xbf58476d1ce4e5b9);
    h = wmul(h ^ load64(s + 16), 0x94d049bb133111eb);
    h = wmul(h ^ load64(s + 24), 0xbf58476d1ce4e5b9);
    return cs_mix(h);
}

fn cs_hb(p: u64, n: u64) -> u64 {
    let h = 0x84222325cbf29ce4;
    let i = 0;
    while i < n fuel 256 {
        h = wmul(h ^ load8(p + i), 0x100000001b3);
        i = i + 1;
    }
    return cs_mix(h);
}

// nibble i of a 32-byte key
fn cs_nib(k: u64, i: u64) -> u64 {
    let b = load8(k + i / 2);
    if i % 2 == 0 {
        return b >> 4;
    }
    return b & 15;
}

// ---- entries ----

fn cs_ae(i: u64) -> u64 {
    if i >= CS_AN {
        cs_die(CS_E_AFULL);
    }
    return bufaddr(cs_ar) + i * CS_AE;
}
fn cs_se(i: u64) -> u64 {
    if i >= CS_SN {
        cs_die(CS_E_SFULL);
    }
    return bufaddr(cs_sr) + i * CS_SE;
}
fn cs_ne(i: u64) -> u64 {
    if i >= CS_NN {
        cs_die(CS_E_ROW);
    }
    return bufaddr(cs_nr) + i * CS_NE;
}
fn cs_fr(f: u64) -> u64 {
    if f >= CS_FN {
        cs_die(CS_E_FRAME);
    }
    return bufaddr(cs_frames) + f * FRSZ;
}
fn cs_afl(e: u64) -> u64 {
    return load64(e + A_FL);
}
fn cs_aex(e: u64) -> u64 {
    return (load64(e + A_FL) & AF_E) != 0;
}

// ---- init and open ----

fn cs_init() -> u64 {
    if cs_ready == 1 {
        return 0;
    }
    st_keccak256(bufaddr(cs_zero), 0, bufaddr(cs_kempty));
    store8(bufaddr(cs_tb), 128);
    st_keccak256(bufaddr(cs_tb), 1, bufaddr(cs_eroot));
    cs_ready = 1;
    return 0;
}

fn cs_clear_caches() -> u64 {
    let i = 0;
    while i < CS_AN fuel CS_AN {
        cs_atag[i] = 0;
        store64(cs_ae(i) + A_FL, 0);
        i = i + 1;
    }
    i = 0;
    while i < CS_SN fuel CS_SN {
        cs_stag[i] = 0;
        store32(cs_se(i) + S_FL, 0);
        i = i + 1;
    }
    i = 0;
    while i < CS_NN fuel CS_NN {
        cs_ntag[i] = 0;
        store64(cs_ne(i) + N_META, 0);
        i = i + 1;
    }
    i = 0;
    while i < CS_CN fuel CS_CN {
        cs_ctag[i] = 0;
        i = i + 1;
    }
    return 0;
}

// Opens the store over the device as it is (a fresh device or one a crash
// cut back to its last commit): every cache empty, the head from the M row.
// Returns 1 when the device held a store, 0 when it was empty.
fn cs_open() -> u64 {
    cs_init();
    cs_clear_caches();
    cs_jn = 0;
    cs_jcp = 0;
    cs_jgen = cs_jgen + 1;
    cs_dan = 0;
    cs_dsn = 0;
    cs_inblk = 0;
    cs_taint = 0;
    cs_poison = 0;
    cs_bcn = 0;
    let k = bufaddr(cs_kb);
    store32(k, 1684104552);    // "head"
    let v = bufaddr(cs_tb);
    let r = pg_get(CS_TM, k, 4, v, 64);
    if r == CS_NONE {
        cs_cp32(bufaddr(cs_head_root), bufaddr(cs_eroot));
        cs_head_num = 0;
        cs_inc = 1;
        cs_inc_c = 1;
        cs_cp32(bufaddr(cs_root), bufaddr(cs_eroot));
        cs_rooted = 1;
        return 0;
    }
    if r != 48 {
        cs_die(CS_E_DEV);
    }
    cs_cp32(bufaddr(cs_head_root), v);
    cs_head_num = load64(v + 32);
    cs_inc = load64(v + 40);
    cs_inc_c = cs_inc;
    cs_cp32(bufaddr(cs_root), v);
    cs_rooted = 1;
    return 1;
}

// ---- the account cache ----

fn cs_afind(addr: u64) -> u64 {
    let h = cs_h20(addr);
    let tag = h | 1;
    let base = ((h >> 7) & (CS_ASETS - 1)) * CS_AWAY;      // CS_ASETS - 1
    let w = 0;
    while w < CS_AWAY fuel CS_AWAY {
        let i = base + w;
        if cs_atag[i] == tag {
            let e = cs_ae(i);
            if (load64(e + A_FL) & AF_V) != 0 && cs_eq20(e + A_ADDR, addr) == 1 {
                return i;
            }
        }
        w = w + 1;
    }
    return CS_NONE;
}

fn cs_avictim(base: u64, tag: u64) -> u64 {
    let w = 0;
    while w < CS_AWAY fuel CS_AWAY {
        if cs_atag[base + w] == 0 {
            return base + w;
        }
        w = w + 1;
    }
    let start = (tag >> 40) % CS_AWAY;
    let k = 0;
    while k < 2 * CS_AWAY fuel CS_AW2 {
        let i = base + (start + k) % CS_AWAY;
        let e = cs_ae(i);
        let fl = load64(e + A_FL);
        if (fl & AF_V) == 0 {
            return i;
        }
        if (fl & (AF_D | AF_S)) == 0 {
            if (fl & AF_R) == 0 {
                cs_inc_st(21, 1);
                return i;
            }
            store64(e + A_FL, fl & (18446744073709551615 ^ AF_R));
        }
        k = k + 1;
    }
    cs_die(CS_E_AFULL);
    return 0;
}

// The entry of addr20, loaded from the device on a miss.
fn cs_aget(addr: u64) -> u64 {
    let i = cs_afind(addr);
    if i != CS_NONE {
        let e = cs_ae(i);
        store64(e + A_FL, load64(e + A_FL) | AF_R);
        cs_inc_st(0, 1);
        return i;
    }
    cs_inc_st(1, 1);
    let h = cs_h20(addr);
    let tag = h | 1;
    let base = ((h >> 7) & (CS_ASETS - 1)) * CS_AWAY;
    i = cs_avictim(base, tag);
    let e = cs_ae(i);
    cs_atag[i] = tag;
    cs_cpy(e + A_ADDR, addr, 20);
    st_keccak256(addr, 20, e + A_HK);
    store64(e + A_JM, 0);
    let r = pg_get(CS_TA, e + A_HK, 32, e + A_NONCE, A_REC);
    if r == CS_NONE {
        cs_zero_n(e + A_NONCE, A_REC);
        cs_cp32(e + A_CH, bufaddr(cs_kempty));
        cs_cp32(e + A_SR, bufaddr(cs_eroot));
        store64(e + A_INC0, 0);
        store64(e + A_FL, AF_V | AF_R);
        return i;
    }
    if r != A_REC {
        cs_die(CS_E_DEV);
    }
    store64(e + A_INC0, load64(e + A_INC));
    store64(e + A_FL, AF_V | AF_E | AF_R);
    return i;
}

fn cs_adirty(i: u64) -> u64 {
    let e = cs_ae(i);
    let fl = load64(e + A_FL);
    if (fl & AF_D) == 0 {
        if cs_dan >= CS_DA {
            cs_die(CS_E_DA);
        }
        cs_dal[cs_dan] = i;
        cs_dan = cs_dan + 1;
        store64(e + A_FL, fl | AF_D);
    }
    cs_rooted = 0;
    return 0;
}

// ---- the journal ----
// [payload][entry index][kind]: kind 1 a slot (its 32-byte value), kind 2
// an account (its record and its exists bit).

fn cs_jpush_a(i: u64) -> u64 {
    let e = cs_ae(i);
    // journaled since the latest checkpoint: that record already holds the
    // value a revert to it (or to an earlier one) must restore
    let jm = load64(e + A_JM);
    if (jm >> 32) == cs_jgen && (jm & 4294967295) >= cs_jcp + 1 {
        return 0;
    }
    if cs_jn + A_REC + 24 > CS_JRB {
        cs_die(CS_E_JR);
    }
    store64(e + A_JM, (cs_jgen << 32) | (cs_jn + 1));
    let p = bufaddr(cs_jr) + cs_jn;
    cs_cpy(p, e + A_NONCE, A_REC);
    store64(p + A_REC, load64(e + A_FL) & AF_E);
    store64(p + A_REC + 8, i);
    store64(p + A_REC + 16, 2);
    cs_jn = cs_jn + A_REC + 24;
    return 0;
}

fn cs_jpush_s(i: u64) -> u64 {
    if cs_jn + 48 > CS_JRB {
        cs_die(CS_E_JR);
    }
    let p = bufaddr(cs_jr) + cs_jn;
    cs_cp32(p, cs_se(i) + S_VAL);
    store64(p + 32, i);
    store64(p + 40, 1);
    cs_jn = cs_jn + 48;
    return 0;
}

var cs_jcp: u64;                   // the latest checkpoint's (or revert's) journal position
var cs_jgen: u64;                  // the journal's generation: a block's records (A_JM's high half)
@total fn state_checkpoint() -> u64 {
    cs_jcp = cs_jn;
    return cs_jn;
}

@trusted("the journal's records: cs_jr below cs_jn, each one cs_jpush_a or cs_jpush_s wrote") fn state_revert(cp: u64) -> u64 {
    if cp > cs_jn {
        cs_die(CS_E_REV);
    }
    let n = 0;
    while cs_jn > cp && n < CS_JRB fuel CS_JRB {
        let p = bufaddr(cs_jr) + cs_jn;
        let kind = load64(p - 8);
        let i = load64(p - 16);
        if kind == 1 {
            let q = p - 48;
            cs_cp32(cs_se(i) + S_VAL, q);
            cs_jn = cs_jn - 48;
        } else {
            let q = p - A_REC - 24;
            let e = cs_ae(i);
            store64(e + A_JM, 0);
            let ns = load64(e + A_NS);
            cs_cpy(e + A_NONCE, q, A_REC);
            if cs_canary == 3 {
                store64(e + A_NS, ns);
            }
            let fl = load64(e + A_FL);
            store64(e + A_FL, (fl & (18446744073709551615 ^ AF_E)) | load64(q + A_REC));
            cs_jn = cs_jn - A_REC - 24;
        }
        n = n + 1;
    }
    cs_jcp = cp;
    cs_rooted = 0;
    return IfRes.Ok;
}

// ---- writes: the open block ----

fn cs_write_ok() -> u64 {
    cs_init();
    if cs_poison == 1 {
        cs_die(CS_E_POISON);
    }
    if cs_inblk == 0 {
        cs_inblk = 1;
        cs_num = wadd(cs_head_num, 1);
    }
    return 0;
}

// Account i made to exist (fresh incarnation, empty storage); journaled
// by the caller.
fn cs_acreate(i: u64) -> u64 {
    let e = cs_ae(i);
    store64(e + A_NONCE, 0);
    cs_zero_n(e + A_BAL, 32);
    cs_cp32(e + A_CH, bufaddr(cs_kempty));
    cs_zero_n(e + A_CC, 32);
    cs_cp32(e + A_SR, bufaddr(cs_eroot));
    if cs_canary != 6 || load64(e + A_INC) == 0 {
        store64(e + A_INC, cs_inc);
        cs_inc = cs_inc + 1;
    }
    store64(e + A_NS, 0);
    store64(e + A_FL, load64(e + A_FL) | AF_E);
    return 0;
}

// The account entry of addr20 for a write: journaled, existing.
fn cs_awrite(addr: u64) -> u64 {
    cs_write_ok();
    let i = cs_aget(addr);
    cs_jpush_a(i);
    if cs_aex(cs_ae(i)) == 0 {
        cs_acreate(i);
    }
    cs_adirty(i);
    return i;
}

fn cs_set_account(addr: u64, nonce: u64, bal32: u64, ch32: u64) -> u64 {
    let i = cs_awrite(addr);
    let e = cs_ae(i);
    store64(e + A_NONCE, nonce);
    cs_cp32(e + A_BAL, bal32);
    cs_cp32(e + A_CH, ch32);
    return 0;
}

fn cs_set_cc(addr: u64, h32: u64) -> u64 {
    let i = cs_awrite(addr);
    cs_cp32(cs_ae(i) + A_CC, h32);
    return 0;
}

fn cs_set_ch(addr: u64, ch32: u64) -> u64 {
    let i = cs_awrite(addr);
    cs_cp32(cs_ae(i) + A_CH, ch32);
    return 0;
}

fn cs_destroy(addr: u64) -> u64 {
    cs_write_ok();
    let i = cs_aget(addr);
    let e = cs_ae(i);
    if cs_aex(e) == 0 {
        return 0;
    }
    cs_jpush_a(i);
    store64(e + A_NONCE, 0);
    cs_zero_n(e + A_BAL, 32);
    cs_cp32(e + A_CH, bufaddr(cs_kempty));
    cs_zero_n(e + A_CC, 32);
    cs_cp32(e + A_SR, bufaddr(cs_eroot));
    store64(e + A_INC, cs_inc);
    cs_inc = cs_inc + 1;
    store64(e + A_NS, 0);
    store64(e + A_FL, load64(e + A_FL) & (18446744073709551615 ^ AF_E));
    cs_adirty(i);
    return 0;
}

// ---- the slot cache ----

fn cs_sfind(addr: u64, slot: u64, inc: u64, h: u64) -> u64 {
    let tag = h | 1;
    let base = ((h >> 7) & (CS_SSETS - 1)) * CS_SWAY;      // CS_SSETS - 1
    let w = 0;
    while w < CS_SWAY fuel CS_SWAY {
        let i = base + w;
        if cs_stag[i] == tag {
            let e = cs_se(i);
            if (load32(e + S_FL) & SF_V) != 0 && load32(e + S_INC) == inc && cs_eq20(e + S_ADDR, addr) == 1 && cs_eq32(e + S_SLOT, slot) == 1 {
                return i;
            }
        }
        w = w + 1;
    }
    return CS_NONE;
}

fn cs_svictim(base: u64, tag: u64) -> u64 {
    let w = 0;
    while w < CS_SWAY fuel CS_SWAY {
        if cs_stag[base + w] == 0 {
            return base + w;
        }
        w = w + 1;
    }
    let start = (tag >> 40) % CS_SWAY;
    let k = 0;
    while k < 2 * CS_SWAY fuel CS_SW2 {
        let i = base + (start + k) % CS_SWAY;
        let e = cs_se(i);
        let fl = load32(e + S_FL);
        if (fl & SF_V) == 0 {
            return i;
        }
        if (fl & SF_D) == 0 {
            if (fl & SF_R) == 0 {
                cs_inc_st(22, 1);
                return i;
            }
            store32(e + S_FL, fl & 4294967291);   // ~SF_R
        }
        k = k + 1;
    }
    cs_die(CS_E_SFULL);
    return 0;
}

// keccak(slot) of entry e, made once.
fn cs_shs(e: u64) -> u64 {
    let fl = load32(e + S_FL);
    if (fl & SF_H) == 0 {
        st_keccak256(e + S_SLOT, 32, e + S_HS);
        store32(e + S_FL, fl | SF_H);
    }
    return e + S_HS;
}

// The device key of a slot: keccak(addr) | incarnation | keccak(slot),
// into k (68 bytes).
fn cs_skey(k: u64, hk: u64, inc: u64, hs: u64) -> u64 {
    cs_cp32(k, hk);
    store8(k + 32, (inc >> 24) & 255);
    store8(k + 33, (inc >> 16) & 255);
    store8(k + 34, (inc >> 8) & 255);
    store8(k + 35, inc & 255);
    cs_cp32(k + 36, hs);
    return 68;
}

// A trimmed big-endian value of n bytes at v into the 32-byte word at out.
fn cs_untrim(out: u64, v: u64, n: u64) -> u64 {
    if n > 32 {
        cs_die(CS_E_DEV);
    }
    cs_zero_n(out, 32);
    cs_cpy(out + 32 - n, v, n);
    return 0;
}

// The first nonzero byte of a 32-byte word (32 when zero).
fn cs_lead(v: u64) -> u64 {
    let i = 0;
    while i < 32 && load8(v + i) == 0 fuel 32 {
        i = i + 1;
    }
    return i;
}

// The slot entry of (account i, slot32), loaded on a miss; an account
// without nonzero slots answers zero without a device read.
fn cs_sget(ai: u64, slot: u64) -> u64 {
    let ae = cs_ae(ai);
    let inc = load64(ae + A_INC);
    let h = cs_h52(ae + A_ADDR, slot);
    let i = cs_sfind(ae + A_ADDR, slot, inc, h);
    if i != CS_NONE {
        let e = cs_se(i);
        store32(e + S_FL, load32(e + S_FL) | SF_R);
        cs_inc_st(2, 1);
        return i;
    }
    let tag = h | 1;
    let base = ((h >> 7) & (CS_SSETS - 1)) * CS_SWAY;
    i = cs_svictim(base, tag);
    let e = cs_se(i);
    cs_stag[i] = tag;
    cs_cpy(e + S_ADDR, ae + A_ADDR, 20);
    cs_cp32(e + S_SLOT, slot);
    store32(e + S_INC, inc);
    store32(e + S_FL, SF_V | SF_R);
    if cs_aex(ae) == 0 || load64(ae + A_NS) == 0 {
        cs_zero_n(e + S_VAL, 32);
        cs_inc_st(4, 1);
        return i;
    }
    cs_inc_st(3, 1);
    let hs = cs_shs(e);
    let k = bufaddr(cs_kb);
    cs_skey(k, ae + A_HK, inc, hs);
    let v = bufaddr(cs_tb);
    let r = pg_get(CS_TS, k, 68, v, 32);
    if r == CS_NONE {
        cs_zero_n(e + S_VAL, 32);
    } else {
        cs_untrim(e + S_VAL, v, r);
    }
    return i;
}

fn cs_sload(addr: u64, slot: u64, out: u64) -> u64 {
    cs_init();
    let ai = cs_aget(addr);
    let ae = cs_ae(ai);
    if cs_aex(ae) == 0 || load64(ae + A_NS) == 0 {
        cs_inc_st(4, 1);
        cs_zero_n(out, 32);
        return 0;
    }
    let i = cs_sget(ai, slot);
    cs_cp32(out, cs_se(i) + S_VAL);
    return 0;
}

fn cs_sstore(addr: u64, slot: u64, val: u64) -> u64 {
    cs_write_ok();
    let ai = cs_aget(addr);
    let ae = cs_ae(ai);
    if cs_aex(ae) == 0 {
        cs_jpush_a(ai);
        cs_acreate(ai);
        cs_adirty(ai);
    }
    let i = cs_sget(ai, slot);
    let e = cs_se(i);
    if cs_eq32(e + S_VAL, val) == 1 {
        return 0;
    }
    let oz = cs_z32(e + S_VAL);
    let nz = cs_z32(val);
    if oz != nz {
        cs_jpush_a(ai);
        let ns = load64(ae + A_NS);
        if oz == 1 {
            store64(ae + A_NS, ns + 1);
        } else {
            store64(ae + A_NS, ns - 1);
        }
    }
    cs_jpush_s(i);
    cs_cp32(e + S_VAL, val);
    let fl = load32(e + S_FL);
    if (fl & SF_D) == 0 {
        if cs_dsn >= CS_DS {
            cs_die(CS_E_DS);
        }
        cs_dsl[cs_dsn] = i | (ai << 32);    // the slot and its account (pinned by AF_S)
        cs_dsn = cs_dsn + 1;
        store32(e + S_FL, fl | SF_D);
    }
    cs_adirty(ai);
    store64(ae + A_FL, load64(ae + A_FL) | AF_S);
    return 0;
}

// ---- code ----

fn cs_cfind(h32: u64) -> u64 {
    let h = load64(h32) | 1;
    let base = ((h >> 8) & (CS_CSETS - 1)) * CS_CWAY;        // CS_CSETS - 1
    let w = 0;
    while w < CS_CWAY fuel CS_CWAY {
        let i = base + w;
        if cs_ctag[i] == h && cs_eq32(bufaddr(cs_chash) + 32 * i, h32) == 1 {
            cs_cref[i] = 1;
            return i;
        }
        w = w + 1;
    }
    return CS_NONE;
}

fn cs_cvictim(h: u64) -> u64 {
    let base = ((h >> 8) & (CS_CSETS - 1)) * CS_CWAY;
    let start = (h >> 40) % CS_CWAY;
    let k = 0;
    while k < 2 * CS_CWAY fuel CS_CW2 {
        let i = base + (start + k) % CS_CWAY;
        if cs_ctag[i] == 0 || cs_cref[i] == 0 {
            return i;
        }
        cs_cref[i] = 0;
        k = k + 1;
    }
    return base + start;
}

fn cs_cput_cache(h32: u64, code: u64, n: u64) -> u64 {
    if n > CS_CSLOT {
        return 0;
    }
    let h = load64(h32) | 1;
    let i = cs_cvictim(h);
    cs_ctag[i] = h;
    cs_cp32(bufaddr(cs_chash) + 32 * i, h32);
    cs_cpy(bufaddr(cs_cbytes) + CS_CSLOT * i, code, n);
    cs_clen[i] = n;
    cs_cref[i] = 1;
    return 0;
}

// The code of h32: its address (into if_code's cs_code_len), or 0 when
// the store has none.
var cs_code_len: u64;
fn cs_code(h32: u64) -> u64 {
    cs_init();
    if cs_eq32(h32, bufaddr(cs_kempty)) == 1 {
        cs_code_len = 0;
        return bufaddr(cs_zero);
    }
    let i = cs_cfind(h32);
    if i != CS_NONE {
        cs_inc_st(17, 1);
        cs_code_len = cs_clen[i];
        return bufaddr(cs_cbytes) + CS_CSLOT * i;
    }
    cs_inc_st(18, 1);
    let h = load64(h32) | 1;
    i = cs_cvictim(h);
    let p = bufaddr(cs_cbytes) + CS_CSLOT * i;
    let r = pg_get(CS_TC, h32, 32, p, CS_CSLOT);
    if r == CS_NONE {
        return 0;
    }
    if r > CS_CSLOT {
        if r > CS_CBIG {
            cs_die(CS_E_CODE);
        }
        pg_get(CS_TC, h32, 32, bufaddr(cs_cbig), CS_CBIG);
        cs_code_len = r;
        return bufaddr(cs_cbig);
    }
    cs_ctag[i] = h;
    cs_cp32(bufaddr(cs_chash) + 32 * i, h32);
    cs_clen[i] = r;
    cs_cref[i] = 1;
    cs_code_len = r;
    return p;
}

// A code row by its hash (a snapshot's or a diff's code; h32 its keccak,
// which the caller checked).
fn cs_put_code(code: u64, n: u64, h32: u64) -> u64 {
    cs_init();
    if n == 0 {
        return 0;
    }
    if n > CS_CBIG {
        cs_die(CS_E_CODE);
    }
    if cs_cfind(h32) == CS_NONE {
        pg_put(CS_TC, h32, 32, code, n);
        cs_inc_st(15, n);
        cs_cput_cache(h32, code, n);
    }
    return 0;
}

// Code rows are content-addressed: written at once (an aborted block
// leaves only an unreferenced row).
fn cs_set_code(addr: u64, code: u64, n: u64) -> u64 {
    cs_write_ok();
    let h = bufaddr(cs_tb) + 256;
    st_keccak256(code, n, h);
    if n > 0 {
        if n > CS_CBIG {
            cs_die(CS_E_CODE);
        }
        if cs_cfind(h) == CS_NONE {
            pg_put(CS_TC, h, 32, code, n);
            cs_inc_st(15, n);
            cs_cput_cache(h, code, n);
        }
        if cs_diff_on == 1 {
            cs_bcode_add(h);
        }
    }
    let hh = bufaddr(cs_tb) + 320;
    cs_cp32(hh, h);
    cs_set_ch(addr, hh);
    return 0;
}

// ---- the trie row cache ----

fn cs_nfind(k: u64, kl: u64, h: u64) -> u64 {
    let tag = h | 1;
    let base = ((h >> 7) & (CS_NSETS - 1)) * CS_NWAY;      // CS_NSETS - 1
    let w = 0;
    while w < CS_NWAY fuel CS_NWAY {
        let i = base + w;
        if cs_ntag[i] == tag {
            let e = cs_ne(i);
            let m = load64(e + N_META);
            if (m & NF_V) != 0 && (m & 255) == kl && cs_eqn(e + N_KEY, k, kl) == 1 {
                store64(e + N_META, m | NF_R);
                return i;
            }
        }
        w = w + 1;
    }
    return CS_NONE;
}

fn cs_nvictim(h: u64) -> u64 {
    let base = ((h >> 7) & (CS_NSETS - 1)) * CS_NWAY;
    let w = 0;
    while w < CS_NWAY fuel CS_NWAY {
        if cs_ntag[base + w] == 0 {
            return base + w;
        }
        w = w + 1;
    }
    let start = (h >> 40) % CS_NWAY;
    let k = 0;
    while k < 2 * CS_NWAY fuel CS_NW2 {
        let i = base + (start + k) % CS_NWAY;
        let e = cs_ne(i);
        let m = load64(e + N_META);
        if (m & NF_V) == 0 {
            return i;
        }
        if (m & NF_R) == 0 {
            cs_inc_st(23, 1);
            return i;
        }
        store64(e + N_META, m & (18446744073709551615 ^ NF_R));
        k = k + 1;
    }
    return base + start;
}

// The row of key k (kl bytes): its cache entry, read from the device on a
// miss (an absent row is cached as absent).
fn cs_nget(k: u64, kl: u64) -> u64 {
    let h = cs_hb(k, kl);
    let i = cs_nfind(k, kl, h);
    if i != CS_NONE {
        cs_inc_st(5, 1);
        return i;
    }
    cs_inc_st(6, 1);
    i = cs_nvictim(h);
    let e = cs_ne(i);
    cs_ntag[i] = h | 1;
    cs_cpy(e + N_KEY, k, kl);
    let r = pg_get(CS_TN, k, kl, e + N_VAL, CS_ROWCAP);
    if r == CS_NONE {
        store64(e + N_META, kl | NF_V | NF_ABS | NF_R);
        return i;
    }
    if r > CS_ROWCAP {
        cs_die(CS_E_ROW);
    }
    store64(e + N_META, kl | (r << 8) | NF_V | NF_R);
    return i;
}

// The row key of the current trie at path cs_path[0..d) into cs_kb.
fn cs_rowkey(d: u64) -> u64 {
    let k = bufaddr(cs_kb);
    cs_cpy(k, bufaddr(cs_tid), 36);
    store8(k + 36, d);
    let n = (d + 1) / 2;
    let j = 0;
    while j < n fuel 32 {
        let hi = cs_path[2 * j];
        let lo = 0;
        if 2 * j + 1 < d {
            lo = cs_path[2 * j + 1];
        }
        store8(k + 37 + j, (hi << 4) | lo);
        j = j + 1;
    }
    return 37 + n;
}

fn cs_nput(kl: u64, v: u64, vl: u64) -> u64 {
    let k = bufaddr(cs_kb);
    if vl > CS_ROWCAP {
        cs_die(CS_E_ROW);
    }
    let h = cs_hb(k, kl);
    let i = cs_nfind(k, kl, h);
    if i != CS_NONE {
        let e = cs_ne(i);
        let m = load64(e + N_META);
        if (m & NF_ABS) == 0 && ((m >> 8) & 65535) == vl && cs_eqn(e + N_VAL, v, vl) == 1 {
            cs_inc_st(10, 1);
            return 0;
        }
    } else {
        i = cs_nvictim(h);
        cs_ntag[i] = h | 1;
    }
    let e = cs_ne(i);
    cs_cpy(e + N_KEY, k, kl);
    cs_cpy(e + N_VAL, v, vl);
    store64(e + N_META, kl | (vl << 8) | NF_V | NF_R);
    cs_can_n = cs_can_n + 1;
    if cs_canary == 2 && cs_can_n % 5 == 0 {
        return 0;
    }
    pg_put(CS_TN, k, kl, v, vl);
    cs_taint = 1;
    cs_inc_st(7, 1);
    cs_inc_st(9, wadd(vl, kl));
    return 0;
}

fn cs_row_del(d: u64) -> u64 {
    let kl = cs_rowkey(d);
    let k = bufaddr(cs_kb);
    let h = cs_hb(k, kl);
    let i = cs_nfind(k, kl, h);
    if i != CS_NONE {
        let e = cs_ne(i);
        let m = load64(e + N_META);
        if (m & NF_ABS) != 0 {
            return 0;
        }
    } else {
        i = cs_nvictim(h);
        cs_ntag[i] = h | 1;
    }
    let e = cs_ne(i);
    cs_cpy(e + N_KEY, k, kl);
    store64(e + N_META, kl | NF_V | NF_ABS | NF_R);
    pg_del(CS_TN, k, kl);
    cs_taint = 1;
    cs_inc_st(8, 1);
    return 0;
}

// ---- rows <-> frames ----

// The row at path depth d into frame f: 0 absent, 1 a branch row, 2 a
// leaf root (its key into cs_rootkey, its root into cs_rootref).
fn cs_row_load(f: u64, d: u64) -> u64 {
    let kl = cs_rowkey(d);
    let i = cs_nget(bufaddr(cs_kb), kl);
    let e = cs_ne(i);
    let m = load64(e + N_META);
    if (m & NF_ABS) != 0 {
        return 0;
    }
    let vl = (m >> 8) & 65535;
    let p = e + N_VAL;
    let kind = load8(p);
    if kind == 2 {
        if vl < 34 {
            cs_die(CS_E_TRIE);
        }
        cs_cp32(bufaddr(cs_rootkey), p + 1);
        let rl = load8(p + 33);
        if rl > 32 || 34 + rl > vl {
            cs_die(CS_E_TRIE);
        }
        store8(bufaddr(cs_rootref), rl);
        cs_cpy(bufaddr(cs_rootref) + 1, p + 34, rl);
        return 2;
    }
    if kind != 1 {
        cs_die(CS_E_TRIE);
    }
    let fr = cs_fr(f);
    store64(fr + FR_D, d);
    let ne = load8(p + 1);
    if ne > 63 {
        cs_die(CS_E_TRIE);
    }
    store64(fr + FR_E, ne);
    let j = 0;
    while j < ne fuel 64 {
        let b = load8(p + 2 + j / 2);
        if j % 2 == 0 {
            store8(fr + FR_X + j, b >> 4);
        } else {
            store8(fr + FR_X + j, b & 15);
        }
        j = j + 1;
    }
    let off = 2 + (ne + 1) / 2;
    let bl = load8(p + off);
    if bl > 32 {
        cs_die(CS_E_TRIE);
    }
    store64(fr + FR_BL, bl);
    cs_cpy(fr + FR_B, p + off + 1, bl);
    off = off + 1 + bl;
    let mask = load8(p + off) | (load8(p + off + 1) << 8);
    off = off + 2;
    let c = 0;
    while c < 16 fuel 16 {
        store8(fr + FR_K + c, 0);
        store64(fr + FR_VS + 8 * c, VS_NONE);
        if ((mask >> c) & 1) == 1 {
            let ck = load8(p + off);
            let rl = load8(p + off + 1);
            if (ck != 1 && ck != 2) || rl > 32 {
                cs_die(CS_E_TRIE);
            }
            store8(fr + FR_K + c, ck);
            store8(fr + FR_RL + c, rl);
            cs_cpy(fr + FR_R + 32 * c, p + off + 2, rl);
            off = off + 2 + rl;
            if ck == 1 {
                cs_cp32(fr + FR_LK + 32 * c, p + off);
                off = off + 32;
            }
        }
        c = c + 1;
    }
    if off > vl {
        cs_die(CS_E_TRIE);
    }
    return 1;
}

// Frame f's row (its references valid) to the device at path depth d.
fn cs_row_write(f: u64, d: u64) -> u64 {
    let fr = cs_fr(f);
    let p = bufaddr(cs_rowb);
    store8(p, 1);
    let ne = load64(fr + FR_E);
    store8(p + 1, ne);
    let nb = (ne + 1) / 2;
    let j = 0;
    while j < nb fuel 32 {
        let hi = load8(fr + FR_X + 2 * j);
        let lo = 0;
        if 2 * j + 1 < ne {
            lo = load8(fr + FR_X + 2 * j + 1);
        }
        store8(p + 2 + j, (hi << 4) | lo);
        j = j + 1;
    }
    let off = 2 + nb;
    let bl = load64(fr + FR_BL);
    if bl > 32 {
        cs_die(CS_E_TRIE);
    }
    store8(p + off, bl);
    cs_cpy(p + off + 1, fr + FR_B, bl);
    off = off + 1 + bl;
    let mask = 0;
    let c = 0;
    while c < 16 fuel 16 {
        if load8(fr + FR_K + c) != 0 {
            mask = mask | (1 << c);
        }
        c = c + 1;
    }
    store8(p + off, mask & 255);
    store8(p + off + 1, mask >> 8);
    off = off + 2;
    c = 0;
    while c < 16 fuel 16 {
        let ck = load8(fr + FR_K + c);
        if ck != 0 {
            let rl = load8(fr + FR_RL + c);
            store8(p + off, ck);
            store8(p + off + 1, rl);
            cs_cpy(p + off + 2, fr + FR_R + 32 * c, rl);
            off = off + 2 + rl;
            if ck == 1 {
                cs_cp32(p + off, fr + FR_LK + 32 * c);
                off = off + 32;
            }
        }
        c = c + 1;
    }
    let kl = cs_rowkey(d);
    return cs_nput(kl, p, off);
}

fn cs_row_leafroot(key: u64, ref: u64, rl: u64) -> u64 {
    let p = bufaddr(cs_rowb);
    store8(p, 2);
    cs_cp32(p + 1, key);
    store8(p + 33, rl);
    cs_cpy(p + 34, ref, rl);
    let kl = cs_rowkey(0);
    return cs_nput(kl, p, 34 + rl);
}

// ---- RLP of nodes ----

// The reference of the n-byte node at enc into out: the node itself
// under 32 bytes, else its keccak. Returns its length.
fn cs_ref(enc: u64, n: u64, out: u64) -> u64 {
    if n < 32 {
        cs_cpy(out, enc, n);
        return n;
    }
    st_keccak256(enc, n, out);
    return 32;
}

// A list header for a payload of n bytes at p (returns its length).
fn cs_lhdr(p: u64, n: u64) -> u64 {
    if n <= 55 {
        store8(p, 192 + n);
        return 1;
    }
    if n <= 255 {
        store8(p, 248);
        store8(p + 1, n);
        return 2;
    }
    store8(p, 249);
    store8(p + 1, n >> 8);
    store8(p + 2, n & 255);
    return 3;
}

// The string s (n bytes) as an RLP item at p (returns its length).
fn cs_str(p: u64, s: u64, n: u64) -> u64 {
    if n == 1 && load8(s) < 128 {
        store8(p, load8(s));
        return 1;
    }
    if n <= 55 {
        store8(p, 128 + n);
        cs_cpy(p + 1, s, n);
        return 1 + n;
    }
    if n <= 255 {
        store8(p, 184);
        store8(p + 1, n);
        cs_cpy(p + 2, s, n);
        return 2 + n;
    }
    store8(p, 185);
    store8(p + 1, n >> 8);
    store8(p + 2, n & 255);
    cs_cpy(p + 3, s, n);
    return 3 + n;
}

// A 32-byte word as an RLP integer item at p.
fn cs_uint(p: u64, w: u64) -> u64 {
    let z = cs_lead(w);
    if z == 32 {
        store8(p, 128);
        return 1;
    }
    return cs_str(p, w + z, 32 - z);
}

fn cs_u64item(p: u64, v: u64) -> u64 {
    if v == 0 {
        store8(p, 128);
        return 1;
    }
    let t = bufaddr(cs_tb) + 448;
    let n = 0;
    let x = v;
    while x != 0 && n < 8 fuel 8 {
        n = n + 1;
        x = x >> 8;
    }
    let j = 0;
    while j < n fuel 8 {
        store8(t + j, (v >> (8 * (n - 1 - j))) & 255);
        j = j + 1;
    }
    return cs_str(p, t, n);
}

// The hex-prefix path item of nibbles k[from..to) (one nibble per byte
// in a nibble array when nib == 1, else of the 32-byte key k) at p.
fn cs_hp(p: u64, k: u64, nib: u64, from: u64, to: u64, leaf: u64) -> u64 {
    let n = to - from;
    let t = bufaddr(cs_tb) + 384;
    let flag = 0;
    if leaf == 1 {
        flag = 2;
    }
    let i = from;
    let o = 1;
    if n % 2 == 1 {
        let x = 0;
        if nib == 1 {
            x = load8(k + i);
        } else {
            x = cs_nib(k, i);
        }
        store8(t, ((flag + 1) << 4) | x);
        i = i + 1;
    } else {
        store8(t, flag << 4);
    }
    while i < to fuel 64 {
        let a = 0;
        let b = 0;
        if nib == 1 {
            a = load8(k + i);
            b = load8(k + i + 1);
        } else {
            a = cs_nib(k, i);
            b = cs_nib(k, i + 1);
        }
        store8(t + o, (a << 4) | b);
        o = o + 1;
        i = i + 2;
    }
    return cs_str(p, t, o);
}

// The value item of a leaf (the RLP string holding rlp(value)) at p, from
// its source: a change (vs >= 2: cs_chs[vs - 2]'s entry) or the device.
fn cs_val_item(p: u64, key: u64, vs: u64) -> u64 {
    let inner = bufaddr(cs_tb);
    let il = 0;
    if cs_tkind == 2 {
        let w = bufaddr(cs_tb) + 128;
        if vs >= 2 {
            cs_cp32(w, cs_se(cs_chs[vs - 2]) + S_VAL);
        } else {
            let k = bufaddr(cs_kb2);
            cs_cpy(k, bufaddr(cs_tid), 36);
            cs_cp32(k + 36, key);
            let v = bufaddr(cs_tb) + 192;
            let r = pg_get(CS_TS, k, 68, v, 32);
            cs_inc_st(20, 1);
            if r == CS_NONE {
                cs_die(CS_E_TRIE);
            }
            cs_untrim(w, v, r);
        }
        il = cs_uint(inner, w);
    } else {
        let rec = 0;
        if vs >= 2 {
            rec = cs_ae(cs_chs[vs - 2]) + A_NONCE;
        } else {
            rec = bufaddr(cs_tb) + 192;
            let r = pg_get(CS_TA, key, 32, rec, A_REC);
            cs_inc_st(20, 1);
            if r != A_REC {
                cs_die(CS_E_TRIE);
            }
        }
        // rlp([nonce, balance, storage root, code hash (, 0x00 || commitment)])
        let q = inner + 3;
        let o = cs_u64item(q, load64(rec));
        o = o + cs_uint(q + o, rec + 8);
        store8(q + o, 160);
        cs_cp32(q + o + 1, rec + 104);
        o = o + 33;
        store8(q + o, 160);
        cs_cp32(q + o + 1, rec + 40);
        o = o + 33;
        if cs_z32(rec + 72) == 0 {
            store8(q + o, 161);
            store8(q + o + 1, 0);
            cs_cp32(q + o + 2, rec + 72);
            o = o + 34;
        }
        let hl = cs_lhdr(bufaddr(cs_tb) + 480, o);
        cs_cpy(inner + 3 - hl, bufaddr(cs_tb) + 480, hl);
        inner = inner + 3 - hl;
        il = o + hl;
    }
    return cs_str(p, inner, il);
}

// The reference of the leaf of key at depth d (its path the key's nibbles
// from d) into out.
fn cs_ref_leaf(key: u64, d: u64, vs: u64, out: u64) -> u64 {
    let b = bufaddr(cs_eb);
    let q = b + 3;
    let o = cs_hp(q, key, 0, d, 64, 1);
    o = o + cs_val_item(q + o, key, vs);
    let t = bufaddr(cs_tb) + 496;
    let hl = cs_lhdr(t, o);
    cs_cpy(q - hl, t, hl);
    return cs_ref(q - hl, o + hl, out);
}

// The reference of an extension of nibbles x[0..e) over a branch of
// reference bref (bl bytes) into out (the branch's own when e is 0).
fn cs_ref_ext(x: u64, e: u64, bref: u64, bl: u64, out: u64) -> u64 {
    if e == 0 {
        cs_cpy(out, bref, bl);
        return bl;
    }
    let b = bufaddr(cs_eb);
    let q = b + 3;
    let o = cs_hp(q, x, 1, 0, e, 0);
    if bl == 32 {
        store8(q + o, 160);
        cs_cp32(q + o + 1, bref);
        o = o + 33;
    } else {
        cs_cpy(q + o, bref, bl);
        o = o + bl;
    }
    let t = bufaddr(cs_tb) + 496;
    let hl = cs_lhdr(t, o);
    cs_cpy(q - hl, t, hl);
    return cs_ref(q - hl, o + hl, out);
}

// Frame f's branch: every leaf child's reference made where it is stale,
// then the branch's own reference (FR_BL, FR_B).
fn cs_enc_branch(f: u64) -> u64 {
    let fr = cs_fr(f);
    let dd = load64(fr + FR_D) + load64(fr + FR_E) + 1;
    let c = 0;
    while c < 16 fuel 16 {
        if load8(fr + FR_K + c) == 1 {
            let vs = load64(fr + FR_VS + 8 * c);
            if vs != VS_NONE {
                let rl = cs_ref_leaf(fr + FR_LK + 32 * c, dd, vs, fr + FR_R + 32 * c);
                store8(fr + FR_RL + c, rl);
                store64(fr + FR_VS + 8 * c, VS_NONE);
            }
        }
        c = c + 1;
    }
    let b = bufaddr(cs_eb);
    let q = b + 3;
    let o = 0;
    c = 0;
    while c < 16 fuel 16 {
        let ck = load8(fr + FR_K + c);
        if ck == 0 {
            store8(q + o, 128);
            o = o + 1;
        } else {
            let rl = load8(fr + FR_RL + c);
            if rl == 32 {
                store8(q + o, 160);
                cs_cp32(q + o + 1, fr + FR_R + 32 * c);
                o = o + 33;
            } else {
                cs_cpy(q + o, fr + FR_R + 32 * c, rl);
                o = o + rl;
            }
        }
        c = c + 1;
    }
    store8(q + o, 128);
    o = o + 1;
    let t = bufaddr(cs_tb) + 496;
    let hl = cs_lhdr(t, o);
    cs_cpy(q - hl, t, hl);
    let bl = cs_ref(q - hl, o + hl, fr + FR_B);
    store64(fr + FR_BL, bl);
    return 0;
}

// ---- the trie update ----

fn cs_ch_del(c: u64) -> u64 {
    if cs_tkind == 2 {
        return cs_z32(cs_se(cs_chs[c]) + S_VAL);
    }
    return cs_aex(cs_ae(cs_chs[c])) == 0;
}

// The result of a child update into child slot i of frame f.
fn cs_set_child(f: u64, i: u64) -> u64 {
    let fr = cs_fr(f);
    if cs_rk == 3 {
        return 0;
    }
    store8(fr + FR_K + i, cs_rk);
    if cs_rk == 1 {
        cs_cp32(fr + FR_LK + 32 * i, cs_rkey);
        store64(fr + FR_VS + 8 * i, cs_rvs);
    } else if cs_rk == 2 {
        store8(fr + FR_RL + i, cs_rrl);
        cs_cpy(fr + FR_R + 32 * i, bufaddr(cs_rr), cs_rrl);
        store64(fr + FR_VS + 8 * i, VS_NONE);
    }
    return 0;
}

fn cs_ll_push(k: u64, vs: u64) -> u64 {
    if cs_llp + 2 > CS_LLN {
        cs_die(CS_E_FRAME);
    }
    cs_ll[cs_llp] = k;
    cs_ll[cs_llp + 1] = vs;
    cs_llp = cs_llp + 2;
    return 0;
}

// A new subtrie at path depth d (cs_path[0..d)) from the leaves
// cs_ll[la..lb) (pairs), sorted: its rows written, its result in cs_rk.
fn cs_build(f: u64, d: u64, la: u64, lb: u64) -> u64 {
    let n = (lb - la) / 2;
    if n == 0 {
        cs_rk = 0;
        return 0;
    }
    if n == 1 {
        cs_rk = 1;
        cs_rkey = cs_ll[la];
        cs_rvs = cs_ll[la + 1];
        return 0;
    }
    let k0 = cs_ll[la];
    let k1 = cs_ll[lb - 2];
    let j = 0;
    while d + j < 64 && cs_nib(k0, d + j) == cs_nib(k1, d + j) fuel 64 {
        j = j + 1;
    }
    if d + j >= 64 {
        cs_die(CS_E_TRIE);            // two leaves of one key
    }
    let fr = cs_fr(f);
    store64(fr + FR_D, d);
    store64(fr + FR_E, j);
    let t = 0;
    while t < j fuel 64 {
        let x = cs_nib(k0, d + t);
        store8(fr + FR_X + t, x);
        cs_path[d + t] = x;
        t = t + 1;
    }
    let c = 0;
    while c < 16 fuel 16 {
        store8(fr + FR_K + c, 0);
        store64(fr + FR_VS + 8 * c, VS_NONE);
        c = c + 1;
    }
    let dd = d + j;
    let a = la;
    while a < lb fuel CS_LLN {
        let i = cs_nib(cs_ll[a], dd);
        let b = a + 2;
        while b < lb && cs_nib(cs_ll[b], dd) == i fuel CS_LLN {
            b = b + 2;
        }
        cs_path[dd] = i;
        cs_build(f + 1, dd + 1, a, b);
        cs_set_child(f, i);
        a = b;
    }
    cs_enc_branch(f);
    cs_row_write(f, d);
    cs_rk = 2;
    cs_rrl = cs_ref_ext(fr + FR_X, j, fr + FR_B, load64(fr + FR_BL), bufaddr(cs_rr));
    return 0;
}

// The changes cs_chk[a..b) under an empty child (xk 0) or a leaf child of
// key xk: a new subtrie of the changes that write and that leaf (unless a
// change replaces it); cs_rk 3 when the child stays as it is.
fn cs_build_ch(f: u64, d: u64, a: u64, b: u64, xk: u64) -> u64 {
    let base = cs_llp;
    let xdone = 0;
    if xk == 0 {
        xdone = 1;
    }
    let xin = 0;
    let c = a;
    while c < b fuel CS_DS {
        let k = cs_chk[c];
        if xdone == 0 {
            let r = cs_cmpn(xk, k, 32);
            if r == 0 {
                cs_ll_push(xk, VS_DEV);
                xdone = 1;
                xin = 1;
            } else if r == 1 {
                xdone = 1;
            }
        }
        if cs_ch_del(c) == 0 {
            cs_ll_push(k, c + 2);
        }
        c = c + 1;
    }
    if xdone == 0 {
        cs_ll_push(xk, VS_DEV);
        xin = 1;
    }
    if xin == 1 && cs_llp - base == 2 {
        cs_llp = base;
        cs_rk = 3;
        return 0;
    }
    cs_build(f, d, base, cs_llp);
    cs_llp = base;
    return 0;
}

// Frame f's node at path depth d after its children's updates: its row
// written, moved up or deleted, its result in cs_rk.
fn cs_norm(f: u64, d: u64) -> u64 {
    let fr = cs_fr(f);
    let e = load64(fr + FR_E);
    let cnt = 0;
    let li = 0;
    let c = 0;
    while c < 16 fuel 16 {
        if load8(fr + FR_K + c) != 0 {
            cnt = cnt + 1;
            li = c;
        }
        c = c + 1;
    }
    if cnt == 0 {
        cs_row_del(d);
        cs_rk = 0;
        return 0;
    }
    let dd = d + e;
    if cnt == 1 && load8(fr + FR_K + li) == 1 {
        cs_row_del(d);
        cs_rk = 1;
        cs_rkey = fr + FR_LK + 32 * li;
        let vs = load64(fr + FR_VS + 8 * li);
        if vs == VS_NONE && cs_canary != 4 {
            vs = VS_DEV;
        }
        cs_rvs = vs;
        return 0;
    }
    if cnt == 1 {
        // the one child, a branch row, moves up here: its extension grows
        // by this one's and the nibble between
        let t = 0;
        while t < e fuel 64 {
            cs_path[d + t] = load8(fr + FR_X + t);
            t = t + 1;
        }
        cs_path[dd] = li;
        let g = cs_fr(f + 1);
        if cs_row_load(f + 1, dd + 1) != 1 {
            cs_die(CS_E_TRIE);
        }
        cs_row_del(dd + 1);
        let e2 = load64(g + FR_E);
        let ne = e + 1 + e2;
        if ne > 63 {
            cs_die(CS_E_TRIE);
        }
        // shift the child's extension right by e + 1 and put ours before it
        let s = e2;
        while s > 0 fuel 64 {
            store8(g + FR_X + s - 1 + e + 1, load8(g + FR_X + s - 1));
            s = s - 1;
        }
        t = 0;
        while t < e fuel 64 {
            store8(g + FR_X + t, load8(fr + FR_X + t));
            t = t + 1;
        }
        store8(g + FR_X + e, li);
        store64(g + FR_E, ne);
        store64(g + FR_D, d);
        cs_row_write(f + 1, d);
        cs_rk = 2;
        cs_rrl = cs_ref_ext(g + FR_X, ne, g + FR_B, load64(g + FR_BL), bufaddr(cs_rr));
        return 0;
    }
    cs_enc_branch(f);
    cs_row_write(f, d);
    cs_rk = 2;
    cs_rrl = cs_ref_ext(fr + FR_X, e, fr + FR_B, load64(fr + FR_BL), bufaddr(cs_rr));
    return 0;
}

// The changes cs_chk[lo..hi) into the branch row at path depth d.
fn cs_upd(f: u64, d: u64, lo: u64, hi: u64) -> u64 {
    if cs_row_load(f, d) != 1 {
        cs_die(CS_E_TRIE);
    }
    let fr = cs_fr(f);
    let e = load64(fr + FR_E);
    let k0 = cs_chk[lo];
    let k1 = cs_chk[hi - 1];
    let j = 0;
    while j < e fuel 64 {
        let x = load8(fr + FR_X + j);
        if cs_nib(k0, d + j) != x || cs_nib(k1, d + j) != x {
            break;
        }
        j = j + 1;
    }
    if j < e {
        // split: the row moves down below a new branch at depth d + j,
        // under nibble x[j], keeping the rest of its extension
        let t = 0;
        while t < e fuel 64 {
            cs_xs[t] = load8(fr + FR_X + t);
            t = t + 1;
        }
        t = 0;
        while t <= j fuel 64 {
            cs_path[d + t] = cs_xs[t];
            t = t + 1;
        }
        let rest = e - j - 1;
        t = 0;
        while t < rest fuel 64 {
            store8(fr + FR_X + t, cs_xs[j + 1 + t]);
            t = t + 1;
        }
        store64(fr + FR_E, rest);
        store64(fr + FR_D, d + j + 1);
        cs_row_write(f, d + j + 1);
        let ml = cs_ref_ext(fr + FR_X, rest, fr + FR_B, load64(fr + FR_BL), bufaddr(cs_mref));
        store64(fr + FR_D, d);
        store64(fr + FR_E, j);
        t = 0;
        while t < j fuel 64 {
            store8(fr + FR_X + t, cs_xs[t]);
            t = t + 1;
        }
        let c = 0;
        while c < 16 fuel 16 {
            store8(fr + FR_K + c, 0);
            store64(fr + FR_VS + 8 * c, VS_NONE);
            c = c + 1;
        }
        let xj = cs_xs[j];
        store8(fr + FR_K + xj, 2);
        store8(fr + FR_RL + xj, ml);
        cs_cpy(fr + FR_R + 32 * xj, bufaddr(cs_mref), ml);
        store64(fr + FR_BL, 0);
        e = j;
    }
    let dd = d + e;
    let t = 0;
    while t < e fuel 64 {
        cs_path[d + t] = load8(fr + FR_X + t);
        t = t + 1;
    }
    let a = lo;
    while a < hi fuel CS_DS {
        let i = cs_nib(cs_chk[a], dd);
        let b = a + 1;
        while b < hi && cs_nib(cs_chk[b], dd) == i fuel CS_DS {
            b = b + 1;
        }
        cs_path[dd] = i;
        let ck = load8(fr + FR_K + i);
        if ck == 0 {
            cs_build_ch(f + 1, dd + 1, a, b, 0);
        } else if ck == 1 {
            cs_build_ch(f + 1, dd + 1, a, b, fr + FR_LK + 32 * i);
        } else {
            cs_upd(f + 1, dd + 1, a, b);
        }
        cs_set_child(f, i);
        a = b;
    }
    return cs_norm(f, d);
}

// The m changes cs_chk / cs_chs (sorted by key) applied to the trie
// cs_tid: its new root into out.
fn cs_trie_apply(m: u64, out: u64) -> u64 {
    cs_inc_st(16, 1);
    cs_llp = 0;
    if m == 0 {
        cs_die(CS_E_TRIE);
    }
    let r = cs_row_load(0, 0);
    if r == 0 {
        cs_build_ch(0, 0, 0, m, 0);
    } else if r == 2 {
        cs_build_ch(0, 0, 0, m, bufaddr(cs_rootkey));
    } else {
        cs_upd(0, 0, 0, m);
    }
    if cs_rk == 0 {
        cs_row_del(0);
        cs_cp32(out, bufaddr(cs_eroot));
    } else if cs_rk == 1 {
        let rl = cs_ref_leaf(cs_rkey, 0, cs_rvs, out);
        if rl != 32 {
            cs_die(CS_E_TRIE);
        }
        cs_row_leafroot(cs_rkey, out, 32);
    } else if cs_rk == 2 {
        if cs_rrl == 32 {
            cs_cp32(out, bufaddr(cs_rr));
        } else {
            st_keccak256(bufaddr(cs_rr), cs_rrl, out);
        }
    } else {
        cs_cpy(out, bufaddr(cs_rootref) + 1, 32);
    }
    return 0;
}

// ---- sorting the changes ----

// Entries x, y: 0 when x sorts first. kind 2: slots by (address, hashed
// slot); kind 1: accounts by hashed address.
fn cs_before(x: u64, y: u64, kind: u64) -> u64 {
    if kind == 2 {
        // by account entry (one per address), then hashed slot
        let xa = x >> 32;
        let ya = y >> 32;
        if xa != ya {
            return xa < ya;
        }
        let a = cs_se(x & 4294967295) + S_HS;
        let b = cs_se(y & 4294967295) + S_HS;
        let p = bswap(load64(a));
        let q = bswap(load64(b));
        if p != q {
            return p < q;
        }
        return cs_cmpn(a, b, 32) == 0;
    }
    let p = bswap(load64(cs_ae(x) + A_HK));
    let q = bswap(load64(cs_ae(y) + A_HK));
    if p != q {
        return p < q;
    }
    return cs_cmpn(cs_ae(x) + A_HK, cs_ae(y) + A_HK, 32) == 0;
}

// cs_srt[0..n) sorted (merge sort through cs_srt2).
fn cs_sort(n: u64, kind: u64) -> u64 {
    let w = 1;
    let src = 0;
    while w < n fuel 64 {
        let i = 0;
        while i < n fuel CS_DS {
            let mid = i + w;
            if mid > n {
                mid = n;
            }
            let end = i + 2 * w;
            if end > n {
                end = n;
            }
            let p = i;
            let q = mid;
            let o = i;
            while o < end fuel CS_DS {
                let takep = 0;
                if p < mid {
                    if q >= end {
                        takep = 1;
                    } else {
                        let x = 0;
                        let y = 0;
                        if src == 0 {
                            x = cs_srt[p];
                            y = cs_srt[q];
                        } else {
                            x = cs_srt2[p];
                            y = cs_srt2[q];
                        }
                        if cs_before(y, x, kind) == 0 {
                            takep = 1;
                        }
                    }
                }
                let v = 0;
                if takep == 1 {
                    if src == 0 { v = cs_srt[p]; } else { v = cs_srt2[p]; }
                    p = p + 1;
                } else {
                    if src == 0 { v = cs_srt[q]; } else { v = cs_srt2[q]; }
                    q = q + 1;
                }
                if src == 0 { cs_srt2[o] = v; } else { cs_srt[o] = v; }
                o = o + 1;
            }
            i = end;
        }
        src = 1 - src;
        w = w * 2;
    }
    if src == 1 {
        let i = 0;
        while i < n fuel CS_DS {
            cs_srt[i] = cs_srt2[i];
            i = i + 1;
        }
    }
    return 0;
}

// ---- roots and commits ----

// The root of the state now (the committed state and the open block) into
// cs_root: every storage trie with written slots, then the account trie.
fn cs_root_calc() -> u64 {
    cs_init();
    if cs_rooted == 1 {
        return 0;
    }
    cs_inc_st(19, 1);
    // storage tries
    let n = 0;
    let i = 0;
    while i < cs_dsn fuel CS_DS {
        let s = cs_dsl[i];
        cs_shs(cs_se(s & 4294967295));
        cs_srt[n] = s;
        n = n + 1;
        i = i + 1;
    }
    cs_sort(n, 2);
    cs_tkind = 2;
    let g = 0;
    while g < n fuel CS_DS {
        let ai = cs_srt[g] >> 32;
        let h = g + 1;
        while h < n && (cs_srt[h] >> 32) == ai fuel CS_DS {
            h = h + 1;
        }
        let ae = cs_ae(ai);
        if cs_aex(ae) == 1 {
            let inc = load64(ae + A_INC);
            let m = 0;
            let x = g;
            while x < h fuel CS_DS {
                let si = cs_srt[x] & 4294967295;
                let se = cs_se(si);
                if load32(se + S_INC) == inc {
                    cs_chk[m] = se + S_HS;
                    cs_chs[m] = si;
                    m = m + 1;
                }
                x = x + 1;
            }
            if m > 0 {
                cs_cp32(bufaddr(cs_tid), ae + A_HK);
                let t = bufaddr(cs_tid);
                store8(t + 32, (inc >> 24) & 255);
                store8(t + 33, (inc >> 16) & 255);
                store8(t + 34, (inc >> 8) & 255);
                store8(t + 35, inc & 255);
                cs_trie_apply(m, ae + A_SR);
            }
        }
        g = h;
    }
    // the account trie
    n = 0;
    i = 0;
    while i < cs_dan fuel CS_DA {
        cs_srt[n] = cs_dal[i];
        n = n + 1;
        i = i + 1;
    }
    if n > 0 {
        cs_sort(n, 1);
        i = 0;
        while i < n fuel CS_DA {
            cs_chk[i] = cs_ae(cs_srt[i]) + A_HK;
            cs_chs[i] = cs_srt[i];
            i = i + 1;
        }
        cs_tkind = 1;
        cs_zero_n(bufaddr(cs_tid), 40);
        cs_trie_apply(n, bufaddr(cs_root));
    } else {
        cs_cp32(bufaddr(cs_root), bufaddr(cs_head_root));
    }
    cs_rooted = 1;
    return 0;
}

fn cs_state_root(out: u64) -> u64 {
    cs_root_calc();
    cs_cp32(out, bufaddr(cs_root));
    return 0;
}

// Makes the open block durable: the flat rows, the head row, pg_sync.
// Returns 0, or 1 when the device's sync failed and cs_sync_soft is set.
fn cs_commit() -> u64 {
    cs_init();
    if cs_poison == 1 {
        cs_die(CS_E_POISON);
    }
    cs_root_calc();
    let i = 0;
    while i < cs_dsn fuel CS_DS {
        let se = cs_se(cs_dsl[i] & 4294967295);
        let ae = cs_ae(cs_dsl[i] >> 32);
        let inc = load32(se + S_INC);
        if cs_aex(ae) == 1 && load64(ae + A_INC) == inc && (cs_canary != 1 || i > 0) {
            let k = bufaddr(cs_kb);
            cs_skey(k, ae + A_HK, inc, cs_shs(se));
            let z = cs_lead(se + S_VAL);
            if z == 32 {
                pg_del(CS_TS, k, 68);
                cs_inc_st(14, 1);
            } else {
                pg_put(CS_TS, k, 68, se + S_VAL + z, 32 - z);
                cs_inc_st(13, 1);
                cs_inc_st(15, 68 + 32 - z);
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < cs_dan fuel CS_DA {
        let ae = cs_ae(cs_dal[i]);
        if cs_aex(ae) == 1 {
            pg_put(CS_TA, ae + A_HK, 32, ae + A_NONCE, A_REC);
            cs_inc_st(15, 32 + A_REC);
        } else {
            pg_del(CS_TA, ae + A_HK, 32);
        }
        cs_inc_st(12, 1);
        i = i + 1;
    }
    if cs_diff_on == 1 {
        cs_diff_build();
    }
    let k = bufaddr(cs_kb);
    store32(k, 1684104552);    // "head"
    let v = bufaddr(cs_tb);
    cs_cp32(v, bufaddr(cs_root));
    store64(v + 32, cs_num);
    store64(v + 40, cs_inc);
    pg_put(CS_TM, k, 4, v, 48);
    if cs_nosync == 1 {
        // the step machine syncs once at the step's end (the host allows
        // one pg_sync per step): blocks committed in one step land together
    } else if pg_sync() != 0 {
        if cs_sync_soft == 1 {
            return 1;
        }
        cs_die(CS_E_SYNC);
    }
    cs_inc_st(11, 1);
    // the block's entries are the committed values now
    i = 0;
    while i < cs_dsn fuel CS_DS {
        let s = cs_dsl[i] & 4294967295;
        let se = cs_se(s);
        let fl = load32(se + S_FL) & 4294967293;  // ~SF_D
        let ai = cs_dsl[i] >> 32;
        if load64(cs_ae(ai) + A_INC) != load32(se + S_INC) {
            fl = 0;                                // a destroyed incarnation's
            cs_stag[s] = 0;
        }
        store32(se + S_FL, fl);
        i = i + 1;
    }
    i = 0;
    while i < cs_dan fuel CS_DA {
        let ae = cs_ae(cs_dal[i]);
        store64(ae + A_INC0, load64(ae + A_INC));
        store64(ae + A_FL, load64(ae + A_FL) & (18446744073709551615 ^ (AF_D | AF_S)));
        i = i + 1;
    }
    cs_dan = 0;
    cs_dsn = 0;
    cs_jn = 0;
    cs_jcp = 0;
    cs_jgen = cs_jgen + 1;
    cs_bcn = 0;
    cs_cp32(bufaddr(cs_head_root), bufaddr(cs_root));
    cs_head_num = cs_num;
    cs_inc_c = cs_inc;
    cs_taint = 0;
    cs_inblk = 0;
    return 0;
}

// Drops the open block. Before its root wrote rows: its entries are read
// again from the device. After: the trie rows it wrote are in the step's
// transaction, so every key it wrote goes back to its committed value (the
// flat rows, which only a commit writes) and the tries are walked again
// with those values: the trie is a function of its contents, so its rows
// come back to the committed ones (the root must be the head's, else the
// store halts).
fn cs_abort() -> u64 {
    cs_init();
    cs_bcn = 0;
    if cs_taint == 1 && cs_canary != 5 {
        return cs_abort_rows();
    }
    let i = 0;
    if cs_canary == 5 {
        i = cs_dsn;
    }
    while i < cs_dsn fuel CS_DS {
        let s = cs_dsl[i] & 4294967295;
        store32(cs_se(s) + S_FL, 0);
        cs_stag[s] = 0;
        i = i + 1;
    }
    i = 0;
    while i < cs_dan fuel CS_DA {
        let a = cs_dal[i];
        store64(cs_ae(a) + A_FL, 0);
        cs_atag[a] = 0;
        i = i + 1;
    }
    cs_dan = 0;
    cs_dsn = 0;
    cs_jn = 0;
    cs_jcp = 0;
    cs_jgen = cs_jgen + 1;
    // cs_inc stays: an aborted block's incarnations may have rows in the
    // step's transaction, so none is used again
    cs_inblk = 0;
    cs_cp32(bufaddr(cs_root), bufaddr(cs_head_root));
    cs_rooted = 1;
    return 0;
}

fn cs_abort_rows() -> u64 {
    cs_inc_st(24, 1);
    let i = 0;
    while i < cs_dan fuel CS_DA {
        let e = cs_ae(cs_dal[i]);
        let r = pg_get(CS_TA, e + A_HK, 32, e + A_NONCE, A_REC);
        let fl = load64(e + A_FL) & (18446744073709551615 ^ AF_E);
        if r == CS_NONE {
            cs_zero_n(e + A_NONCE, A_REC);
            cs_cp32(e + A_CH, bufaddr(cs_kempty));
            cs_cp32(e + A_SR, bufaddr(cs_eroot));
        } else {
            if r != A_REC {
                cs_die(CS_E_DEV);
            }
            fl = fl | AF_E;
        }
        store64(e + A_INC0, load64(e + A_INC));
        store64(e + A_FL, fl);
        i = i + 1;
    }
    i = 0;
    while i < cs_dsn fuel CS_DS {
        let se = cs_se(cs_dsl[i] & 4294967295);
        let ae = cs_ae(cs_dsl[i] >> 32);
        let inc = load32(se + S_INC);
        cs_zero_n(se + S_VAL, 32);
        if cs_aex(ae) == 1 && load64(ae + A_INC) == inc {
            let k = bufaddr(cs_kb);
            cs_skey(k, ae + A_HK, inc, cs_shs(se));
            let v = bufaddr(cs_tb);
            let r = pg_get(CS_TS, k, 68, v, 32);
            if r != CS_NONE {
                cs_untrim(se + S_VAL, v, r);
            }
        }
        i = i + 1;
    }
    cs_rooted = 0;
    cs_root_calc();
    if cs_eq32(bufaddr(cs_root), bufaddr(cs_head_root)) == 0 {
        cs_die(CS_E_TRIE);
    }
    // the entries hold the committed values: clean again
    i = 0;
    while i < cs_dsn fuel CS_DS {
        let s = cs_dsl[i] & 4294967295;
        let se = cs_se(s);
        let ai = cs_dsl[i] >> 32;
        let fl = load32(se + S_FL) & 4294967293;   // ~SF_D
        if load64(cs_ae(ai) + A_INC) != load32(se + S_INC) {
            fl = 0;
            cs_stag[s] = 0;
        }
        store32(se + S_FL, fl);
        i = i + 1;
    }
    i = 0;
    while i < cs_dan fuel CS_DA {
        let ae = cs_ae(cs_dal[i]);
        store64(ae + A_FL, load64(ae + A_FL) & (18446744073709551615 ^ (AF_D | AF_S)));
        i = i + 1;
    }
    cs_dan = 0;
    cs_dsn = 0;
    cs_jn = 0;
    cs_jcp = 0;
    cs_jgen = cs_jgen + 1;
    // cs_inc stays: an aborted block's incarnations may have rows in the
    // step's transaction, so none is used again
    cs_inblk = 0;
    cs_rooted = 1;
    return 0;
}

// The open block's number, for a block the caller opens.
fn cs_begin(number: u64) -> u64 {
    cs_init();
    if cs_poison == 1 {
        cs_die(CS_E_POISON);
    }
    cs_inblk = 1;
    cs_num = number;
    return 0;
}

// Reads for the caller: the account's fields (0 when it does not exist).
fn cs_account(addr: u64, nonce_out: u64, bal32: u64, ch32: u64) -> u64 {
    cs_init();
    let e = cs_ae(cs_aget(addr));
    if cs_aex(e) == 0 {
        store64(nonce_out, 0);
        cs_zero_n(bal32, 32);
        cs_cp32(ch32, bufaddr(cs_kempty));
        return 0;
    }
    store64(nonce_out, load64(e + A_NONCE));
    cs_cp32(bal32, e + A_BAL);
    cs_cp32(ch32, e + A_CH);
    return 1;
}

fn cs_cc(addr: u64, out: u64) -> u64 {
    cs_init();
    let e = cs_ae(cs_aget(addr));
    if cs_aex(e) == 0 {
        cs_zero_n(out, 32);
        return 0;
    }
    cs_cp32(out, e + A_CC);
    return 1;
}

fn cs_exists(addr: u64) -> u64 {
    cs_init();
    return cs_aex(cs_ae(cs_aget(addr)));
}

fn cs_has_storage(addr: u64) -> u64 {
    cs_init();
    let e = cs_ae(cs_aget(addr));
    if cs_aex(e) == 0 {
        return 0;
    }
    return load64(e + A_NS) > 0;
}

// ---- the per-block state diff (TLDIFF01) ----
// What the Chain DO writes to R2 after each commit for the replicas
// (TEMPOFLARE.md, "The state diff"): little-endian u64 words,
//   header (CS_DH bytes): "TLDIFF01", number, parent root (32), root (32),
//     accounts, slots, codes
//   per account the block wrote: address (32, zero padded), flags (bit 0
//     exists, bit 1 wiped: its storage is gone, a new incarnation),
//     nonce, balance (32), code hash (32), TIP-1108 commitment (32)
//   per slot the block wrote, after the accounts: address (32), slot (32),
//     value (32; zero deletes)
//   per code the block created: hash (32), length, bytes padded to 8
//   trailer: "TLDIFFEN", the bytes before it
// A replica applies it with cs_diff_apply over the parent's state (the
// accounts first, so a wiped account's slots land in its new storage) and
// checks the root; the slots carry their preimages, since the replica's
// caches, like the writer's, are keyed by address and slot.

const CS_DH = 104;
const CS_DACC = 144;
const CS_DSLOT = 96;
const CS_BCN = 256;                // codes one block may create (for its diff)
const CS_E_DIFF = 183;             // a diff larger than CS_DFB

var cs_diff_on: u64;
var cs_diff: [u8; CS_DFB];
var cs_diff_n: u64;
var cs_bcode: [u8; 8192];          // CS_BCN * 32: the block's new code hashes
@capacity(CS_BCN, drop) var cs_bcn: u64;

fn cs_bcode_add(h: u64) -> u64 {
    let i = 0;
    while i < cs_bcn fuel CS_BCN {
        if cs_eq32(bufaddr(cs_bcode) + 32 * i, h) == 1 {
            return 0;
        }
        i = i + 1;
    }
    if cs_bcn < CS_BCN {
        cs_cp32(bufaddr(cs_bcode) + 32 * cs_bcn, h);
        cs_bcn = cs_bcn + 1;
        return 0;
    }
    cs_die(CS_E_DIFF);
    return 0;
}

fn cs_dput(n: u64) -> u64 {
    if cs_diff_n + n > CS_DFB {
        cs_die(CS_E_DIFF);
    }
    let p = bufaddr(cs_diff) + cs_diff_n;
    cs_diff_n = cs_diff_n + n;
    return p;
}

fn cs_dmagic(p: u64, last: u64) -> u64 {
    // "TLDIFF01" / "TLDIFFEN"
    store64(p, 0x3130464649444c54);
    if last == 1 {
        store64(p, 0x4e45464649444c54);
    }
    return 0;
}

// The open block's diff into cs_diff (cs_diff_n bytes); its root computed.
fn cs_diff_build() -> u64 {
    cs_root_calc();
    cs_diff_n = 0;
    let h = cs_dput(CS_DH);
    cs_dmagic(h, 0);
    store64(h + 8, cs_num);
    cs_cp32(h + 16, bufaddr(cs_head_root));
    cs_cp32(h + 48, bufaddr(cs_root));
    let na = 0;
    let i = 0;
    while i < cs_dan fuel CS_DA {
        let e = cs_ae(cs_dal[i]);
        let p = cs_dput(CS_DACC);
        cs_zero_n(p, 32);
        cs_cpy(p, e + A_ADDR, 20);
        let fl = 0;
        if cs_aex(e) == 1 {
            fl = 1;
        }
        if load64(e + A_INC) != load64(e + A_INC0) {
            fl = fl | 2;
        }
        store64(p + 32, fl);
        store64(p + 40, load64(e + A_NONCE));
        cs_cp32(p + 48, e + A_BAL);
        cs_cp32(p + 80, e + A_CH);
        cs_cp32(p + 112, e + A_CC);
        na = na + 1;
        i = i + 1;
    }
    let ns = 0;
    i = 0;
    while i < cs_dsn fuel CS_DS {
        let se = cs_se(cs_dsl[i] & 4294967295);
        let ae = cs_ae(cs_dsl[i] >> 32);
        if cs_aex(ae) == 1 && load64(ae + A_INC) == load32(se + S_INC) {
            let p = cs_dput(CS_DSLOT);
            cs_zero_n(p, 32);
            cs_cpy(p, se + S_ADDR, 20);
            cs_cp32(p + 32, se + S_SLOT);
            cs_cp32(p + 64, se + S_VAL);
            ns = ns + 1;
        }
        i = i + 1;
    }
    let nc = 0;
    i = 0;
    while i < cs_bcn fuel CS_BCN {
        let hc = bufaddr(cs_bcode) + 32 * i;
        let c = cs_code(hc);
        if c == 0 {
            cs_die(CS_E_DIFF);
        }
        let n = cs_code_len;
        let p = cs_dput(40);
        cs_cp32(p, hc);
        store64(p + 32, n);
        let q = cs_dput((n + 7) / 8 * 8);
        cs_cpy(q, c, n);
        cs_zero_n(q + n, (n + 7) / 8 * 8 - n);
        nc = nc + 1;
        i = i + 1;
    }
    h = bufaddr(cs_diff);
    store64(h + 80, na);
    store64(h + 88, ns);
    store64(h + 96, nc);
    let end = cs_diff_n;
    let tr = cs_dput(16);
    cs_dmagic(tr, 1);
    store64(tr + 8, end);
    return cs_diff_n;
}

// A diff (n bytes at p) applied as the next block and committed: 0, or 1
// for a malformed diff, 2 when its parent is not the head, 3 when the root
// it reaches is not the diff's.
fn cs_diff_apply(p: u64, n: u64) -> u64 {
    cs_init();
    if n < CS_DH + 16 || load64(p) != 0x3130464649444c54 {
        return 1;
    }
    let na = load64(p + 80);
    let ns = load64(p + 88);
    let nc = load64(p + 96);
    if cs_eq32(p + 16, bufaddr(cs_head_root)) == 0 {
        return 2;
    }
    cs_begin(load64(p + 8));
    let o = CS_DH;
    let i = 0;
    while i < na fuel CS_DA {
        if o + CS_DACC > n {
            return 1;
        }
        let q = p + o;
        let fl = load64(q + 32);
        if (fl & 2) != 0 || (fl & 1) == 0 {
            cs_destroy(q);
        }
        if (fl & 1) == 1 {
            cs_set_account(q, load64(q + 40), q + 48, q + 80);
            cs_set_cc(q, q + 112);
        }
        o = o + CS_DACC;
        i = i + 1;
    }
    i = 0;
    while i < ns fuel CS_DS {
        if o + CS_DSLOT > n {
            return 1;
        }
        let q = p + o;
        cs_sstore(q, q + 32, q + 64);
        o = o + CS_DSLOT;
        i = i + 1;
    }
    i = 0;
    let hc = bufaddr(cs_tb) + 256;
    while i < nc fuel CS_BCN {
        if o + 40 > n {
            return 1;
        }
        let q = p + o;
        let cl = load64(q + 32);
        if cl > CS_CBIG || o + 40 + cl > n {
            return 1;
        }
        st_keccak256(q + 40, cl, hc);
        if cs_eq32(hc, q) == 0 {
            return 1;
        }
        cs_put_code(q + 40, cl, hc);
        o = o + 40 + (cl + 7) / 8 * 8;
        i = i + 1;
    }
    if o + 16 != n || load64(p + o) != 0x4e45464649444c54 {
        return 1;
    }
    cs_root_calc();
    if cs_eq32(bufaddr(cs_root), p + 48) == 0 {
        cs_abort();
        return 3;
    }
    cs_commit();
    return 0;
}

// The bytes of the store's arrays as built (the 64 MiB budget,
// cf/store_cfg.tl): caches, journal, lists, frames, the diff buffer.
@total fn cs_mem_bytes() -> u64 {
    let n = CS_AB + 8 * CS_AN + CS_SB + 8 * CS_SN + CS_NB + 8 * CS_NN;
    n = n + CS_CHB + CS_CBB + 24 * CS_CN + CS_CBIG + CS_JRB;
    n = n + 8 * CS_DA + 40 * CS_DS + 8 * CS_LLN + CS_FN * FRSZ + CS_DFB + 8192;
    return n + 6528;            // the small buffers (paths, keys, rows, scratch)
}
