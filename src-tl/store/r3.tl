// r3.tl: the r3 state-root engine (docs/ENGINE.md 3 item 3), prefix r3_.
//
// The executor streams each transaction's writes (hashed owner, hashed
// slot, value; account changes) into R ring buffers in shared memory, one
// per root worker, and says "close block N"; the workers keep every trie
// they touched resident across blocks (a sparse Merkle Patricia trie per
// owner: leaves, branches, and blinded stubs that hold only a branch's
// reference), update it as writes arrive, hash ahead as the block runs, and
// return root N a few ms after the close. Roots are Ethereum's (the
// account leaf RLP[nonce, balance, storageRoot, codeHash] plus TIP-1108's
// 0xa1 00 || cc when cc is not zero; storage values minimal big-endian
// RLP, zero deletes; keys keccak(addr) and keccak(slot)).
//
// Partition. Worker w owns the nibbles n with (n * R) >> 4 == w of every
// trie: the subtrie of each storage trie and of the account trie under
// first nibble n (its "slot", the child at depth 1 of the trie's root).
// The nonce ring's 6M-leaf trie is spread over every worker; no worker
// ever waits on another while a block runs.
//
// Close of block N, per worker: (1) apply the ring's writes up to the
// CLOSE record, hash every dirty node of its slots, export a summary (the
// slot's reference at depth 1 and its root at depth 0, were it alone) of
// every slot it touched, and set p1 = N; (2) once every worker's p1 >= N,
// the account worker of each owner touched (the worker of the owner's first
// nibble in the account trie) combines its 16 slot summaries into the
// storage root, writes the account leaf, hashes its account slots, exports
// them and sets p2 = N; (3) worker 0, once every p2 >= N, combines the
// account trie's 16 slots into root N. Block N+1's writes queue in the
// rings meanwhile and are applied as soon as (1) of N is done.
//
// Reveal: a stub (a branch whose children were never read) is revealed
// from the provider, the link-time seam to the store: r3p_sum(st, owner,
// key, d, out) (st 0: the account trie, 1: the storage trie of the
// 32-byte hashed owner) gives the summary of every leaf under the first d nibbles of key
// (EMPTY, LEAF, NODE: branch depth, a sample key and the branch's
// reference, or LEAVES: r3p_leaves lists them), as of any state at or
// after the engine's base for keys the engine never wrote (a prefix the
// engine never wrote is unchanged since the base, so any later snapshot
// of the store answers for it). Deleting a leaf next to a stub collapses
// the branch without revealing: a stub's extension path comes from its
// sample key and its branch reference never changes.
//
// The contract (docs/ENGINE.md "Root engine contract"; docs/engine/r3.md):
//   executor   r3_start(R, inline, flush_ops) once, before other shared
//              state is mapped; per write r3_slot(keccak(addr), keccak(slot),
//              value32) (zero deletes), r3_acct(keccak(addr), nonce, bal32,
//              codehash32, cc32) for every account whose fields changed or
//              that is new, r3_delacct(keccak(addr)) for a removed account
//              (storage too); r3_close(N) in order; r3_root(N, out32) waits
//              (0, or a worker's error); block N+1's writes may precede it.
//   provider   r3p_sum(st, owner32, key32, d, out288) and r3p_leaves(st,
//              owner32, key32, d, buf, cap), linked in by the store and
//              called in the workers: what lies under a key prefix, from
//              any state at or after the engine's base (r3_start), since
//              the engine asks only about prefixes it never wrote.
//   write set  r3_ws_attach(ws, wcap, kt, kcap) before r3_start, then
//              r3_wsr(p, off, n) per range of xe's write set instead of an
//              r3_slot per write; r3_ws_done(off + n) before reusing it
//              ("write-set ranges" below).
// Hash-ahead: every flush_ops writes a worker hashes its dirty nodes below
// depth r3_ahk (R3_AHK); the close does the rest, once.
//
// The layout of every buffer is below; r3_sys.tl holds the syscalls.

@deterministic;

const R3_HALT = 87;
const R3_WMAX = 16;

// ---- provider summaries (r3p_sum's out, R3_SB bytes) ----
enum R3Sum {
    Empty,
    Leaf,
    Node,
    Leaves,
}
const R3_SB = 288;        // key 32 @0 | b @32 | bref len @40 | bref 40 @48 | vlen @88 | value 176 @96
const R3_LE = 224;        // r3p_leaves entry: key 32 @0 | vlen @32 | value 176 @40
const R3_LVCAP = 4096;    // leaves of one r3p_leaves answer
const R3_VMAX = 176;      // a leaf's value bytes (RLP of the slot value, or the account list)

// ---- the node pool (private to each process) ----
// 128-byte units; a node's words are r3_pw[16 id ..]:
//   w0 header: kind 0..7 | dirty 8 | rdepth 16..23 (the depth its parent's
//      reference to it was made at; 255: none) | b 24..31 | bref len 32..39 |
//      vlen 48..63
//   leaf (1 unit, value up to 88 bytes; 2 units up to 176): key 4 words BE
//      @1 | value @byte 40
//   stub (1 unit: a branch never revealed): sample key @1 | bref 40 bytes
//      @w5 (the branch's reference); a reveal puts a branch in its place
//   lazy child (no node: the child word R3_LZ, id 15 below the bump start,
//      whose header says R3Kind.Lazy): a branch a reveal found right below
//      its parent (no extension), its reference only in the parent's slot;
//      the first walk that reaches it asks the provider again for its
//      stub (r3_lazy_mat), as does a collapse that would move it
//   branch (3, 4, 5 or 6 units: room for 4, 8, 12 or 16 children; header
//      bits 12..14 the units, 0 for 6; bits 48..63 the children present):
//      sample key @1 | bref 40 bytes @w5 (its own node's reference) |
//      dirty-children mask @w10 | 16 children @w11 | the children's
//      references from byte 216, packed in nibble order: the child at
//      nibble i in slot s (the children present below i) at 216 + 34 s, a
//      length byte then up to 33 bytes (0: not made yet), so a branch
//      encodes from its own lines and never loads a clean child; header
//      bits 48..63 say whose references the slots hold, repacked at the
//      next reader after a walk added or removed a child (r3_repack); it
//      grows a size when a child would not fit, and shrinks when the
//      smaller size keeps two free slots
//   root block (7 units: an owner, or the account trie; header bits 48..63
//      all set, so slot n's reference is at 216 + 34 n): owner key @1 | w5
//      touched epoch | w6 account epoch | w7 account flags | w8 cache | w9
//      put | the slots as a branch's children (mask @w10, ids @w11,
//      references @byte 216) | w96 slots touched this block | w97 loaded
const R3_PW = 2147483648;
const R3_PU = 134217728;
const R3_PB = 17179869184;
enum R3Kind {
    Leaf = 1,
    Branch,
    Stub,
    Long,                // a leaf of 2 units (value over 48 bytes)
    Root,
    Lazy,                // the header of node R3_LZ
}
const R3_LZ = 15;         // a child word: a branch never revealed, kept only as its parent's reference (r3_lazy_mat)
const R3_GROW = 14;       // r3_walk_put's answer: the branch at pool word r3_sloc is full (r3_grow)
const R3_H_RP = 512;      // header bit 9 of a branch: its children changed since its references were packed (r3_repack)
const R3_SHORT = 88;
const R3_B_VAL = 40;      // a leaf's value
const R3_W_MASK = 10;     // a branch's (or root block's) dirty children
const R3_W_KID = 11;      // its children
const R3_B_REFS = 216;    // its children's references, 34 bytes each
const R3_W_XM = 96;       // a root block's slots touched this block
const R3_W_LD = 97;       // its slots loaded
const R3_W_BD = 98;       // a root block's v2 bucket depth + 1 (0: not asked yet; r3p_depth)
const R3_NONE = 255;

// The pool's touched pages: the units below the bump (r3_top, the memory
// bound's "r3_units" input) and the populate window r3_alloc faults ahead
// (two 32 MiB steps), plus the 16 ids below the bump's start.
@mem_fill(r3_top, 128, 67110912, "every pool word r3 reads or writes is in a node id below r3_top (r3_alloc's bump; r3_free's list holds ids it handed out), or in the window r3_alloc populates ahead of the bump") var r3_pw: [u64; 2147483648];
@range(134217728) @mem_input("r3_units") var r3_top: u64;
var r3_frl: [u64; 8];     // free nodes of u units (1..7: leaves and stubs, long leaves, branches of 3..6, root blocks), linked through w1
var r3_live: u64;         // units in use
var r3_nk: [u64; 8];      // live nodes by kind (r3_wstat 17 + kind - 1)

// ---- shared memory (mapped before the workers fork) ----
// ctl: worker w at w * 1024: head @0 (parent) | close @64 (parent) |
//   tail @128 | p1 @192 | p2 @256 | p3 @320 (worker 0) | err @384 |
//   stats @448 (16 words, the worker's) | warm-ups done @640 | write set
//   applied @704 (the mark of the last WSR it finished: r3_ws_done) |
//   write-set entries skipped by kind @712 (r3_wstat 16)
// rings: R3_RCAP records of R3_RE bytes per worker
// exports: worker w, parity q at R3_XOFF + (2 w + q) * R3_XB: count @0,
//   records of R3_XE bytes from @64
// acc: the account trie's 16 slot summaries, parity q at R3_AOFF + q * 2048
// roots: block N's root at R3_OOFF + (N % 64) * 64: N + 1 @0 | root @8
// storage roots: worker w, parity q at R3_SOFF + (2 w + q) * R3_SRB: count
//   @0 | full @8 | block + 1 @16, records of R3_SRE bytes from @64: hashed
//   owner 32 @0 | storage root 32 @32 | exists @64 (every account a
//   worker's phase 2 wrote: r3_sroot_n / r3_sroot_get)
const R3_CTLB = 16384;
const R3_RE = 128;        // kind @0 | aux @8 | key A 32 @16 | key B 32 @48 | value 32 @80 | cc 32 @... (ACCT2)
const R3_RCAP = 65536;
const R3_RB = 8388608;    // R3_RCAP * R3_RE
const R3_ROFF = 16384;
const R3_XE = 128;        // owner 32 @0 | nibble @32 | kind @40 | ref1 len @48 | ref1 40 @56 | root0 32 @96
const R3_XCAP = 65536;
const R3_XB = 8388672;    // 64 + R3_XCAP * R3_XE
const R3_XOFF = 134234112; // R3_ROFF + 16 * R3_RB
const R3_AOFF = 402671616; // R3_XOFF + 32 * R3_XB
const R3_OOFF = 402675712; // R3_AOFF + 4096
const R3_SOFF = 402679808; // R3_OOFF + 4096
const R3_SRE = 72;
const R3_SRCAP = 65536;
const R3_SRB = 4718656;    // 64 + R3_SRCAP * R3_SRE
// v2 bucket records: worker w, parity q at R3_BOFF + (2 w + q) * R3_BKB:
//   count @0 | full @8 | block + 1 @16, records of R3_BKE bytes from @64
//   (r3_bk_n / r3_bk_get; the format is v2's: store/v2_merge.tl v2g_buckets)
const R3_BOFF = 553676800; // R3_SOFF + 32 * R3_SRB
const R3_BKE = 296;
const R3_BKCAP = 131072;
const R3_BKB = 38797376;   // 64 + R3_BKCAP * R3_BKE
const R3_SHB = 1795192832; // R3_BOFF + 32 * R3_BKB
// The last offsets of a word and of a 128-byte record in the R3_SHB span.
const R3_SHB_W = R3_SHB - 8;
const R3_SHB_REC = R3_SHB - 128;

// ring record kinds
enum R3Rec {
    Slot = 1,
    Acct,                // nonce @8 | addr @16 | balance @48 | codehash @80; then an ACCT2 record: cc @16
    Acct2,
    Del,
    Close,
    Stop,
    Warm,                // owner @16: reveal its storage trie ahead (r3_warm)
    Wsr,                 // off @8 | n @16 | mark @24: entries [off, off + n) of the attached write set (r3_wsr)
    Evict,               // close e @8 | next close nb @16 | idle closes k @24 | view @32 (r3_evict)
}

// account flags (root block w7)
const R3_A_PUT = 1;
const R3_A_WIPED = 2;
const R3_A_STOR = 4;

// errors (a worker's err word, r3_root's result)
enum R3Err {
    Ring = 1,
    Export,
    Jobs,
    Pool,
    Dir,
    NoAcct,
    Prov,
    Dead,
    Value,
    Stub,
    Seq,
    Leaves,
    Prod,                // a publish outside r3's producer (r3_prod): exit 100
    Ws,                  // a WSR with no write set attached, over the ring, or an entry whose routing nibble (carried, else kid & 15) is not its slot's first nibble
}

var r3_sh0: u64;          // the shared mapping
var r3_r: u64;            // workers
var r3_inline: u64;       // 1: no fork, the parent is worker 0
var r3_w: u64;            // this process's worker index
var r3_isw: u64;          // 1 in a worker (or the inline parent while it works)
var r3_pid: [u64; 16];
var r3_started: u64;
var r3_err: u64;
var r3_canary: u64;       // tests: 1 skips a dirty-mask bit, 2 keeps a stale eref, 3 drops an export, 12 no bucket records, 13 bucket counts never change, 14 each area's first record dropped, 8 skips the close's walk of the hot leaves, 20 a lazy child's stub keeps the walk's nibble (not its own) at depth d - 1, 21 a repack drops the references it should move, 22 a hot leaf's count goes on from the 8-bit close number alone, 23 a close's export areas rewritten under the old block's tag
var r3_flush_ops: u64;    // writes between flushes of the dirty slots (0: only at close)
var r3_spin: u64;         // idle polls before a futex sleep
var r3_onl: u64;          // 1: workers may run on the leader's core too (TL_FULL_R3_ONL, store/state_r3.tl; on by default)

// the producer's view (the parent)
var r3_head: [u64; 16];
var r3_ptail: [u64; 16];

// ---- per-process scratch ----
var r3_kw: [u64; 4];      // the key being written, BE words
var r3_ow: [u64; 4];      // the owner, BE words
var r3_vb: [u8; 256];     // the value being written (RLP)
var r3_kb: [u8; 32];
var r3_okb: [u8; 32];
var r3_sb: [u8; 288];
var r3_lvb: [u8; 917504]; // R3_LVCAP * R3_LE
var r3_rec: [u8; 256];
var r3_hpb: [u8; 40];
var r3_one: [u8; 640];
var r3_dg: [u8; 32];
var r3_eroot: [u8; 32];   // keccak(0x80)

// ---- small helpers ----

// A halt: a worker first says so in its err word (its parent stops waiting).
@halts("halt primitive: stops the process") fn r3_halt(code: u64) -> ! {
    if r3_sh0 != 0 && r3_isw == 1 {
        r3_shw(1024 * (r3_w & 15) + 384, 100 + code);
    }
    exit(code);
    return 0;
}

// ---- one producer ----
//
// Only the process that started r3 writes its rings (records, heads) or
// stops and kills its workers. Its handle is word 0 of a private page
// r3s_wof maps with MADV_WIPEONFORK: 1 in that process from r3_respawn to
// r3_stop. fork(2) and clone(2) without CLONE_VM give every child the page
// zero-filled, so a forked copy of the producer (a build child, a parallel
// or recovery worker, the mempool process, a front worker, r3's own
// workers, a fork site not written yet) holds no handle, with nothing to
// run at its fork. Every publish takes an R3Prod, which only r3_prod gives
// after reading the handle (one load: no system call on the write path);
// a token goes stale at a fork in the function that holds it (tl0c 118),
// so neither a token nor a handle crosses a fork, and a child that reaches
// a publish halts in r3_prod (exit 100) naming the caller's site.
unit R3Prod = r3_prod until fork;

var r3_wp0: u64;          // the handle's page (r3s_wof)
var r3_ppid: u64;         // the producer's pid (r3_prod's message)
// Workers forked by another process (the stager; docs/engine/r3_bound.md):
// per worker in the control page, its pid @R3_C_PID, the v2 reader slot the
// forker reserved for it @R3_C_SLOT (the forker's to release) and 1 @R3_C_GONE
// once it left on a STOP.
const R3_C_PID = 720;
const R3_C_SLOT = 728;
const R3_C_GONE = 736;
const R3_C_FOOT = 744;    // the worker's pool footprint in units (r3_foot), as of its last close (r3_wstat 23)
const R3_C_EVN = 752;     // storage tries this worker evicted (r3_wstat 24)
const R3_C_EVF = 760;     // evictions the provider's view refused (r3_wstat 25)
var r3_remote: u64;       // producer: 1 while its workers are another process's children
var r3_m_prod: [u8; 48] = "\nr3: a publish outside the producer: pid ";

@span(return, 4096) fn r3_wp() -> u64 {
    if r3_wp0 == 0 {
        exit(R3_HALT);
    }
    return r3_wp0;
}

// 1 in r3's producer while r3 runs, else 0 (a forked child, before a start,
// after a stop).
@total fn r3_isprod() -> u64 {
    if r3_wp0 == 0 {
        return 0;
    }
    if pf_r64(r3_wp(), 4096, 0) != 1 {
        return 0;
    }
    return 1;
}

@total fn r3_prod_set(v: u64) -> u64 {
    if r3_wp0 == 0 {
        r3_wp0 = r3s_wof();
    }
    return pf_w64(r3_wp(), 4096, 0, v);
}

// The producer's token, for a publish by the caller at site (a number its
// file lists); outside the producer: a message and exit 100.
@halts("unreviewed") fn r3_prod(site: u64) -> R3Prod {
    if r3_isprod() == 0 {
        flush();
        let i = 0;
        while i < 48 fuel 48 {
            let c = r3_m_prod[i];
            if c == 0 {
                break;
            }
            put(c);
            i = i + 1;
        }
        put_num(r3s_getpid());
        put(' '); put('('); put('r'); put('3'); put(' '); put('p'); put('i'); put('d'); put(' ');
        put_num(r3_ppid);
        put(')'); put(' '); put('s'); put('i'); put('t'); put('e'); put(' ');
        put_num(site);
        put(10);
        flush();
        exit(R3_HALT + R3Err.Prod);
        return 0;
    }
    return 1;
}

@span(return, R3_SHB) fn r3_sh() -> u64 {
    if r3_sh0 == 0 {
        exit(R3_HALT);
    }
    return r3_sh0;
}

@insns(32)
@total @pre(off <= R3_SHB_W) fn r3_shr(off: u64) -> u64 {
    return pf_r64(r3_sh(), R3_SHB, off);
}

@insns(60)
@total @pre(off <= R3_SHB_W) fn r3_shw(off: u64, v: u64) -> u64 {
    return pf_w64(r3_sh(), R3_SHB, off, v);
}

// Pool word k of node id.
@halts("unreviewed") fn r3_g(id: u64, k: u64) -> u64 {
    if id >= R3_PU - 16 || k >= 160 {
        return r3_halt(R3_HALT);
    }
    return r3_pw[(id << 4) + k];
}

@halts("unreviewed") fn r3_s(id: u64, k: u64, v: u64) -> u64 {
    if id >= R3_PU - 16 || k >= 160 {
        return r3_halt(R3_HALT);
    }
    r3_pw[(id << 4) + k] = v;
    return 0;
}

@total fn r3_kind(id: u64) -> R3Kind {
    return R3Kind(r3_g(id, 0) & 255);
}

@total fn r3_isleaf(id: u64) -> u64 {
    let k = r3_kind(id);
    if k == R3Kind.Leaf || k == R3Kind.Long {
        return 1;
    }
    return 0;
}

// header fields
@total fn r3_hf(id: u64, sh: u64, mask: u64) -> u64 {
    if sh > 63 {
        return 0;
    }
    return (r3_g(id, 0) >> sh) & mask;
}

@total fn r3_hset(id: u64, sh: u64, mask: u64, v: u64) -> u64 {
    if sh > 63 {
        return 0;
    }
    let h = r3_g(id, 0);
    h = (h & not(mask << sh)) | ((v & mask) << sh);
    return r3_s(id, 0, h);
}

@total fn r3_dirty(id: u64) -> u64 {
    return r3_hf(id, 8, 1);
}

@total fn r3_rdepth(id: u64) -> u64 {
    return r3_hf(id, 16, 255);
}

@total fn r3_b(id: u64) -> u64 {
    return r3_hf(id, 24, 255);
}

@total fn r3_rlen(id: u64) -> u64 {
    return r3_hf(id, 32, 255);
}

@total fn r3_erlen(id: u64) -> u64 {
    return r3_hf(id, 40, 255);
}

@total fn r3_vlen(id: u64) -> u64 {
    return r3_hf(id, 48, 65535);
}

// Nibble i of node id's key (sample).
@halts("unreviewed") fn r3_nib(id: u64, i: u64) -> u64 {
    if i >= 64 {
        return r3_halt(R3_HALT);
    }
    let w = r3_g(id, 1 + (i >> 4));
    return (w >> (60 - ((i & 15) << 2))) & 15;
}

@halts("unreviewed") fn r3_knib(i: u64) -> u64 {
    if i >= 64 {
        return r3_halt(R3_HALT);
    }
    return (r3_kw[i >> 4] >> (60 - ((i & 15) << 2))) & 15;
}

// Leading zero nibbles of x (16 for 0).
@total fn r3_clzn(x: u64) -> u64 {
    if x == 0 {
        return 16;
    }
    let n = 0;
    let y = x;
    if (y >> 32) == 0 {
        n = n + 8;
        y = y << 32;
    }
    if (y >> 48) == 0 {
        n = n + 4;
        y = y << 16;
    }
    if (y >> 56) == 0 {
        n = n + 2;
        y = y << 8;
    }
    if (y >> 60) == 0 {
        n = n + 1;
    }
    return n;
}

// The common prefix, in nibbles, of node id's key and r3_kw.
// (Read through the node's span: one check, not one a word.)
@total fn r3_lcpk(id: u64) -> u64 {
    let n = r3_nd(id);
    let j = 0;
    while j < 4 fuel 4 {
        let x = load64(n + 8 + (j << 3)) ^ r3_kw[j];
        if x != 0 {
            return (j << 4) + r3_clzn(x);
        }
        j = j + 1;
    }
    return 64;
}

@total fn r3_lcpn(a: u64, b: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        let x = r3_g(a, 1 + j) ^ r3_g(b, 1 + j);
        if x != 0 {
            return (j << 4) + r3_clzn(x);
        }
        j = j + 1;
    }
    return 64;
}

@total fn r3_keq(id: u64) -> u64 {
    let n = r3_nd(id);
    if load64(n + 8) == r3_kw[0] && load64(n + 16) == r3_kw[1] && load64(n + 24) == r3_kw[2] && load64(n + 32) == r3_kw[3] {
        return 1;
    }
    return 0;
}

// BE words of the 32 bytes at p into r3_kw (sel 0) or r3_ow (sel 1).
@insns(40)
@span(p, 32) fn r3_kload(p: u64, sel: u64) -> u64 {
    if sel == 1 {
        r3_ow[0] = bswap(load64(p));
        r3_ow[1] = bswap(load64(p + 8));
        r3_ow[2] = bswap(load64(p + 16));
        r3_ow[3] = bswap(load64(p + 24));
        return 0;
    }
    r3_kw[0] = bswap(load64(p));
    r3_kw[1] = bswap(load64(p + 8));
    r3_kw[2] = bswap(load64(p + 16));
    r3_kw[3] = bswap(load64(p + 24));
    return 0;
}

// Node id's key (words 1..4) as 32 bytes at p.
@span(p, 32) fn r3_kstore(id: u64, p: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        pf_w64(p, 32, (j << 3), bswap(r3_g(id, 1 + j)));
        j = j + 1;
    }
    return 0;
}

@total fn r3_kset(id: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        r3_s(id, 1 + j, r3_kw[j]);
        j = j + 1;
    }
    return 0;
}

@total fn r3_kcopy(dst: u64, src: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        r3_s(dst, 1 + j, r3_g(src, 1 + j));
        j = j + 1;
    }
    return 0;
}

// Byte offset of node id's byte k in the pool.
@halts("unreviewed") fn r3_bo(id: u64, k: u64) -> u64 {
    if id >= R3_PU - 16 || k >= 1280 {
        return r3_halt(R3_HALT);
    }
    return (id << 7) + k;
}

@total fn r3_ident(a: u64) -> u64 {
    return a;
}

@trusted("r3_pw is a global array of R3_PW words, R3_PB bytes: its address (an argument naming a global array passes its address) maps R3_PB bytes") @span(return, R3_PB) fn r3_pool() -> u64 {
    return r3_ident(r3_pw);
}

// Node id's bytes as one proven span, so the hot paths read and write
// it at constant offsets with no per-access checks: 768 bytes (a branch's
// or a root block's lines; a leaf reads only its own 128 or 256).
@span(return, 768) fn r3_nd(id: u64) -> u64 {
    return mpt_sl(r3_pool(), R3_PB, r3_bo(id, 0), 768);
}

// ---- allocation ----

@halts("unreviewed") fn r3_alloc(units: u64) -> u64 {
    if units > 16 || units == 0 {
        return r3_halt(R3_HALT);
    }
    let id = 0;
    if units <= 7 && r3_frl[units & 7] != 0 {
        id = r3_frl[units & 7];
        r3_frl[units & 7] = r3_g(id, 1);
    } else {
        let t = r3_top;
        if t < 16 {
            t = 16;
        }
        if units > 16 || t >= R3_PU - 32 {
            r3_err = R3Err.Pool;
            return r3_halt(R3_HALT + R3Err.Pool);
        }
        id = t;
        r3_top = t + units;
        // fault the pool in 32 MiB steps ahead of the bump (one madvise
        // instead of a fault per page)
        if (t + units) / 262144 != t / 262144 {
            let nx = ((t + units) / 262144 + 1) * 262144;
            if nx < R3_PU - 262144 {
                r3s_populate(mpt_sl(r3_pool(), R3_PB, (nx << 7), 33554432), 33554432);
            }
        }
    }
    if id >= R3_PU - 16 {
        return r3_halt(R3_HALT);
    }
    // zeroed through one span (word stores), not a checked call a word; a
    // leaf (1 or 2 units) only its header: its key and value are written
    // next, and the bytes past its value are scratch (r3_veq masks them,
    // r3_leaf_msg's length leaves them out)
    let zp = mpt_sl(r3_pool(), R3_PB, r3_bo(id, 0), 2048);
    let zn = units << 4;
    if units <= 2 {
        zn = 1;
    }
    let k = 0;
    while k < zn && k < 256 fuel 256 {
        store64(zp + (k << 3), 0);
        k = k + 1;
    }
    r3_live = wadd(r3_live, units);
    return id;
}

// This worker's pool footprint in units: what its pages hold resident,
// rounded up to the 32 MiB steps r3_alloc faults ahead (huge-page
// multiples), so freed nodes on the free lists and the prefaulted step
// count. It is the worker's own memory (its private dirty pages): the rest
// of its RSS is pages shared with the process that forked it. An upper
// estimate below the first step.
@total fn r3_foot() -> u64 {
    let f = wmul(wadd(r3_top / 262144, 2), 262144);
    if f > R3_PU {
        return R3_PU;
    }
    return f;
}

@total fn r3_kunits(k: R3Kind) -> u64 {
    if k == R3Kind.Leaf || k == R3Kind.Stub {
        return 1;
    }
    if k == R3Kind.Long {
        return 2;
    }
    if k == R3Kind.Root {
        return 7;
    }
    return 6;
}

@total fn r3_units(id: u64) -> u64 {
    let h = r3_g(id, 0);
    if (h & 255) == R3Kind.Branch && ((h >> 12) & 7) != 0 {
        return (h >> 12) & 7;
    }
    return r3_kunits(R3Kind(h & 255));
}

// (Its header read once, the units worked out in place: a free is on
// the walks' paths.)
@insns(90)
@halts("unreviewed") fn r3_free(id: u64) -> u64 {
    if id == 0 {
        return 0;
    }
    if id >= R3_PU - 16 {
        return r3_halt(R3_HALT);
    }
    let w = id << 4;
    let h = r3_pw[w];
    let k = R3Kind(h & 7);
    let u = 6;
    if k == R3Kind.Leaf || k == R3Kind.Stub {
        u = 1;
    } else if k == R3Kind.Long {
        u = 2;
    } else if k == R3Kind.Root {
        u = 7;
    } else if ((h >> 12) & 7) != 0 {
        u = (h >> 12) & 7;
    }
    r3_nk[k] = wsub(r3_nk[k], 1);
    r3_pw[w] = 0;
    r3_pw[w + 1] = r3_frl[u];
    r3_frl[u] = id;
    r3_live = wsub(r3_live, u);
    return 0;
}

// A new node: header kind, dirty, rdepth none.
@insns(3800)
@total fn r3_new(kind: R3Kind) -> u64 {
    let id = r3_alloc(r3_kunits(kind));
    let occ = 0;
    if kind == R3Kind.Root {
        occ = 65535;
    }
    r3_s(id, 0, kind | 256 | (R3_NONE << 16) | (occ << 48));
    r3_nk[kind & 7] = wadd(r3_nk[kind & 7], 1);
    return id;
}

// A leaf of key r3_kw and value r3_vb[0..vl).
@insns(4600)
@halts("unreviewed") fn r3_new_leaf(vl: u64) -> u64 {
    if vl > R3_VMAX {
        r3_err = R3Err.Value;
        return r3_halt(R3_HALT + R3Err.Value);
    }
    let kind = R3Kind.Leaf;
    if vl > R3_SHORT {
        kind = R3Kind.Long;
    }
    let id = r3_new(kind);
    r3_kset(id);
    let ln = r3_nd(id);
    store64(ln, load64(ln) | (vl << 48));
    r3_vcopy(ln, vl);
    return id;
}

// Value r3_vb[0..vl) into the leaf at span ln (byte R3_B_VAL), whole words:
// up to 7 bytes past vl are scratch, inside the leaf (vl <= 88 in one
// unit, <= 176 in two).
@insns(640)
@span(ln, 768) fn r3_vcopy(ln: u64, vl: u64) -> u64 {
    let vb = mpt_sl(bufaddr(r3_vb), 256, 0, 176);
    let k = 0;
    while k * 8 < vl && k < 22 fuel 22 {
        store64(ln + 40 + (k << 3), load64(vb + (k << 3)));
        k = k + 1;
    }
    return 0;
}

// Leaf id's value equals r3_vb[0..vl).
@total fn r3_veq(id: u64, vl: u64) -> u64 {
    if r3_vlen(id) != vl || vl > R3_VMAX {
        return 0;
    }
    // whole words; the last one masked to the value's bytes (the node's
    // bytes past them are a former value's)
    let nv = mpt_sl(r3_pool(), R3_PB, r3_bo(id, R3_B_VAL), 176);
    let vb = bufaddr(r3_vb);
    let k = 0;
    while k * 8 < vl && k < 22 fuel 22 {
        let x = load64(nv + (k << 3)) ^ pf_r64(vb, 256, (k << 3));
        let rem = wsub(vl, (k << 3));
        if rem < 8 {
            x = x & ((1 << ((rem << 3))) - 1);
        }
        if x != 0 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Leaf id takes value r3_vb[0..vl): the same node, or a new one of the
// right size (the old one freed).
@insns(4800)
@halts("unreviewed") fn r3_setval(id: u64, vl: u64) -> u64 {
    if vl > R3_VMAX {
        r3_err = R3Err.Value;
        return r3_halt(R3_HALT + R3Err.Value);
    }
    let k = r3_kind(id);
    let n = id;
    if (k == R3Kind.Leaf && vl > R3_SHORT) || (k == R3Kind.Long && vl <= R3_SHORT) {
        let j = 0;
        while j < 4 fuel 4 {
            r3_kw[j] = r3_g(id, 1 + j);
            j = j + 1;
        }
        r3_free(id);
        return r3_new_leaf(vl);
    }
    // its length and dirty bit in one store, then the value
    let nn = r3_nd(n);
    store64(nn, (load64(nn) & not(65535 << 48)) | ((vl & 65535) << 48) | 256);
    r3_vcopy(nn, vl);
    return n;
}

// A branch at depth b whose sample is r3_kw, with children x (node cx) and
// y (node cy), x != y: the smallest size (3 units), their references not
// made yet.
@total fn r3_new_branch2(b: u64, x: u64, cx: u64, y: u64, cy: u64) -> u64 {
    let id = r3_alloc(3);
    r3_s(id, 0, R3Kind.Branch | 256 | R3_H_RP | (R3_NONE << 16) | (3 << 12));
    r3_nk[R3Kind.Branch] = wadd(r3_nk[R3Kind.Branch], 1);
    r3_kset(id);
    r3_hset(id, 24, 255, b);
    r3_setchild(id, x, cx);
    r3_setchild(id, y, cy);
    r3_markc(id, x);
    r3_markc(id, y);
    return id;
}

// ---- branch sizes: the children's references packed by occupancy ----

// The set bits of a 16-bit mask.
@total fn r3_pc16(m: u64) -> u64 {
    let x = m & 65535;
    x = wsub(x, (x >> 1) & 0x5555);
    x = (x & 0x3333) + ((x >> 2) & 0x3333);
    x = (x + (x >> 4)) & 0x0F0F;
    return (x + (x >> 8)) & 31;
}

// The reference slot of the child at nibble i of a node whose header is
// hd: the children present below i (0..15).
@total fn r3_rslot(hd: u64, i: u64) -> u64 {
    return r3_pc16((hd >> 48) & wsub(1 << (i & 15), 1)) & 15;
}

// The units of a branch whose header is hd.
@total fn r3_hunits(hd: u64) -> u64 {
    let u = (hd >> 12) & 7;
    if u == 0 {
        return 6;
    }
    return u;
}

// A branch of u units holds this many children.
@total fn r3_ucap(u: u64) -> u64 {
    if u == 3 {
        return 4;
    }
    if u == 4 {
        return 8;
    }
    if u == 5 {
        return 12;
    }
    return 16;
}

// The units of the smallest branch holding n children.
@total fn r3_ufor(n: u64) -> u64 {
    if n <= 4 {
        return 3;
    }
    if n <= 8 {
        return 4;
    }
    if n <= 12 {
        return 5;
    }
    return 6;
}

// The children branch p (its node at pool byte pb) holds now: its
// non-zero child words.
@total fn r3_kids(pb: u64) -> u64 {
    let pn = mpt_sl(r3_pool(), R3_PB, pb, 216);
    let m = 0;
    let i = 0;
    while i < 16 fuel 16 {
        if load64(pn + 88 + (i << 3)) != 0 {
            m = m | (1 << i);
        }
        i = i + 1;
    }
    return m;
}

var r3_rpb: [u8; 576];    // r3_repack's copy of the packed references

// Branch p's references packed for the children it holds now. Header bits
// 48..63 say whose references the slots hold (packed in nibble order); a
// walk that adds or removes a child changes only its child word and sets
// R3_H_RP (so it reads none of the reference lines), and the collect, before
// it queues the branch's children or the branch (or a resize, or a reveal)
// repacks: the references of children still held move to their new slots,
// a new child's slot is empty, a removed child's goes. r3_crb then finds a
// child's slot from the bits alone. A root block keeps every slot (its bits
// all set, never R3_H_RP).
@total fn r3_repack(p: u64) -> u64 {
    let pn = r3_nd(p);
    let hd = load64(pn);
    if (hd & R3_H_RP) == 0 || (hd & 255) != R3Kind.Branch {
        return 0;
    }
    let po = (hd >> 48) & 65535;
    let occ = 0;
    let i = 0;
    while i < 16 fuel 16 {
        if load64(pn + 88 + (i << 3)) != 0 {
            occ = occ | (1 << i);
        }
        i = i + 1;
    }
    if occ == po {
        store64(pn, hd & not(R3_H_RP));
        return 0;
    }
    // the old slots aside, then each child still held takes its old
    // slot's bytes in its new slot (a new one an empty slot); the slots
    // counted as the nibbles go
    let tb = mpt_sl(bufaddr(r3_rpb), 576, 0, 576);
    let so = 0;
    i = 0;
    while i < 16 fuel 16 {
        if ((po >> i) & 1) == 1 {
            let a = pn + 216 + 34 * (so & 15);
            let t = tb + 34 * (so & 15);
            store64(t, load64(a));
            store64(t + 8, load64(a + 8));
            store64(t + 16, load64(a + 16));
            store64(t + 24, load64(a + 24));
            store8(t + 32, load8(a + 32));
            store8(t + 33, load8(a + 33));
            so = wadd(so, 1);
        }
        i = i + 1;
    }
    so = 0;
    let sl = 0;
    i = 0;
    while i < 16 fuel 16 {
        let inold = (po >> i) & 1;
        if ((occ >> i) & 1) == 1 {
            let d = pn + 216 + 34 * (sl & 15);
            if inold == 1 && r3_canary != 21 {
                let t2 = tb + 34 * (so & 15);
                store64(d, load64(t2));
                store64(d + 8, load64(t2 + 8));
                store64(d + 16, load64(t2 + 16));
                store64(d + 24, load64(t2 + 24));
                store8(d + 32, load8(t2 + 32));
                store8(d + 33, load8(t2 + 33));
            } else {
                store8(d, 0);
            }
            sl = wadd(sl, 1);
        }
        so = wadd(so, inold);
        i = i + 1;
    }
    store64(pn, (hd & 281474976710655 & not(R3_H_RP)) | (occ << 48));
    return 0;
}

// Branch p (held at pool word loc) moved into a new node of u units (its
// children fit): repacked, its words copied, the new node in loc, p freed.
// The new node's id.
@halts("unreviewed") fn r3_bresize(p: u64, loc: u64, u: u64) -> u64 {
    let ou = r3_units(p);
    r3_repack(p);
    if u < 3 || u > 6 || ou < 3 || ou > 6 || r3_wget(loc) != p || r3_pc16(r3_g(p, 0) >> 48) > r3_ucap(u) {
        return r3_halt(R3_HALT + 52);
    }
    let n = r3_alloc(u);
    let w = u;
    if ou < u {
        w = ou;
    }
    let src = r3_nd(p);
    let dst = r3_nd(n);
    let k = 0;
    while k < (w << 4) && k < 96 fuel 96 {
        store64(dst + (k << 3), load64(src + (k << 3)));
        k = k + 1;
    }
    let us = u;
    if u == 6 {
        us = 0;
    }
    store64(dst, (load64(dst) & not(7 << 12)) | (us << 12));
    r3_nk[R3Kind.Branch] = wadd(r3_nk[R3Kind.Branch], 1);
    r3_wset(loc, n);
    r3_free(p);
    return n;
}

// The full branch r3_walk_put found (at pool word r3_sloc) a size up.
@halts("unreviewed") fn r3_grow() -> u64 {
    let loc = r3_sloc;
    let p = r3_wget(loc);
    let u = r3_units(p);
    if u >= 6 {
        return r3_halt(R3_HALT + 52);
    }
    r3_bresize(p, loc, u + 1);
    return 0;
}

// Child x (not 0) at nibble i of branch p, which has none there and room
// for one more (its reference slot comes with the next repack).
@halts("unreviewed") fn r3_kid_ins(p: u64, i: u64, x: u64) -> u64 {
    let pn = r3_nd(p);
    if load64(pn + 88 + ((i & 15) << 3)) != 0 {
        return r3_halt(R3_HALT + 53);
    }
    store64(pn + 88 + ((i & 15) << 3), x);
    store64(pn, load64(pn) | R3_H_RP);
    return 0;
}

// Branch p's child at nibble i is gone (its slot goes with the next
// repack).
@halts("unreviewed") fn r3_kid_del(p: u64, i: u64) -> u64 {
    let pn = r3_nd(p);
    if load64(pn + 88 + ((i & 15) << 3)) == 0 {
        return r3_halt(R3_HALT + 54);
    }
    store64(pn + 88 + ((i & 15) << 3), 0);
    store64(pn, load64(pn) | R3_H_RP);
    return 0;
}

@halts("unreviewed") fn r3_child(id: u64, i: u64) -> u64 {
    if i >= 16 {
        return r3_halt(R3_HALT);
    }
    return r3_g(id, R3_W_KID + i);
}

@halts("unreviewed") fn r3_setchild(id: u64, i: u64, c: u64) -> u64 {
    if i >= 16 {
        return r3_halt(R3_HALT);
    }
    return r3_s(id, R3_W_KID + i, c);
}

@total fn r3_markc(id: u64, i: u64) -> u64 {
    if i >= 16 {
        return 0;
    }
    r3_s(id, R3_W_MASK, r3_g(id, R3_W_MASK) | (1 << i));
    return 0;
}

// ---- the walk: put and delete with a path ----

const R3_PATH = 72;
var r3_pb: [u64; 72];     // the path's branches (r3_pb[0]: the root block)
var r3_pi: [u64; 72];     // the child taken at each
var r3_pl: [u64; 72];     // the pool word holding each (0 for the root block)
@range(72) var r3_np: u64;
var r3_ops: u64;          // writes since the last flush

// Mark the path's branches dirty (and each one's child on the path).
@insns(5800)
@total fn r3_mark(upto: u64) -> u64 {
    let k = 0;
    while k < upto && k < R3_PATH fuel 72 {
        let b = r3_pb[k];
        let skip = 0;
        if r3_canary == 1 && k == upto - 1 && upto > 2 {
            skip = 1;
        }
        let bn = r3_nd(b);
        if skip == 0 {
            store64(bn + 80, load64(bn + 80) | (1 << (r3_pi[k] & 15)));
        }
        store64(bn, load64(bn) | 256);
        k = k + 1;
    }
    r3_ops = wadd(r3_ops, 1);
    return 0;
}

@halts("unreviewed") fn r3_push(b: u64, i: u64, loc: u64) -> u64 {
    let p = r3_np;
    if p >= R3_PATH - 1 {
        return r3_halt(R3_HALT);
    }
    r3_pb[p] = b;
    r3_pi[p] = i;
    r3_pl[p] = loc;
    r3_np = p + 1;
    return 0;
}

// The pool word of child i of node id (a branch or root block).
@halts("unreviewed") fn r3_cloc(id: u64, i: u64) -> u64 {
    if id >= R3_PU - 16 || i >= 16 {
        return r3_halt(R3_HALT);
    }
    return (id << 4) + R3_W_KID + i;
}

@halts("unreviewed") fn r3_wget(loc: u64) -> u64 {
    if loc >= R3_PW {
        return r3_halt(R3_HALT);
    }
    return r3_pw[loc];
}

@halts("unreviewed") fn r3_wset(loc: u64, v: u64) -> u64 {
    if loc >= R3_PW {
        return r3_halt(R3_HALT);
    }
    r3_pw[loc] = v;
    return 0;
}

// Put key r3_kw -> r3_vb[0..vl) into the trie of root block rb: 0 when
// done, or the stub (or R3_LZ, a lazy child) that must be revealed first
// (stubs 0: halt instead).
@insns(33800)
@halts("unreviewed") fn r3_walk_put(rb: u64, vl: u64, stubs: u64) -> u64 {
    r3_np = 0;
    r3_wd = 0;
    let n0 = r3_knib(0);
    r3_push(rb, n0, 0);
    let loc = r3_cloc(rb, n0);
    let d = 1;
    let it = 0;
    while it < 70 fuel 70 {
        it = it + 1;
        if loc >= R3_PW {
            return r3_halt(R3_HALT);
        }
        let c = r3_pw[loc];
        if c == R3_LZ {
            // a lazy child: revealed as a stub is (r3_reveal makes it one)
            if stubs == 0 {
                r3_err = R3Err.Stub;
                return r3_halt(R3_HALT + R3Err.Stub);
            }
            r3_sloc = loc;
            r3_sld = d;
            return R3_LZ;
        }
        if c == 0 {
            let q = r3_np;
            if q <= 1 || q >= R3_PATH {
                // a root block's slot
                let nl0 = r3_new_leaf(vl);
                r3_wd = 1;
                r3_wset(loc, nl0);
                return r3_written(rb, nl0);
            }
            // a branch's child; a full branch is first moved a size up by
            // the caller (R3_GROW: r3_grow), then walked again
            // (written out: no calls on the walk's path)
            let p = r3_pb[q - 1];
            if p >= R3_PU - 16 {
                return r3_halt(R3_HALT);
            }
            let pu = (r3_pw[p << 4] >> 12) & 7;
            let cap = 16;
            if pu != 0 {
                cap = wsub(pu, 2) << 2;
            }
            let kn = 0;
            let j = 0;
            while j < 16 fuel 16 {
                if r3_pw[(p << 4) + R3_W_KID + j] != 0 {
                    kn = wadd(kn, 1);
                }
                j = j + 1;
            }
            if kn >= cap {
                r3_sloc = r3_pl[q - 1];
                return R3_GROW;
            }
            let nl = r3_new_leaf(vl);
            r3_wd = 1;
            r3_pw[(p << 4) + R3_W_KID + (r3_pi[q - 1] & 15)] = nl;
            r3_pw[p << 4] = r3_pw[p << 4] | R3_H_RP;
            return r3_written(rb, nl);
        }
        let cn = r3_nd(c);
        let hd = load64(cn);
        let k = R3Kind(hd & 255);
        if k == R3Kind.Leaf || k == R3Kind.Long {
            if r3_keq(c) == 1 {
                if r3_veq(c, vl) == 1 {
                    return 0;
                }
                let nv = r3_setval(c, vl);
                r3_wset(loc, nv);
                return r3_written(rb, nv);
            }
            let e = r3_lcpk(c);
            if e < d || e >= 64 {
                return r3_halt(R3_HALT + 20);
            }
            let l = r3_new_leaf(vl);
            let nb = r3_new_branch2(e, r3_nib(c, e), c, r3_knib(e), l);
            r3_wd = 1;
            r3_wset(loc, nb);
            r3_mark(r3_np);
            return 0;
        }
        if k != R3Kind.Branch && k != R3Kind.Stub {
            return r3_halt(R3_HALT + 21);
        }
        let b = (hd >> 24) & 255;
        // nibbles [d, b) are the branch's extension (none when b == d,
        // the dense levels' case: no compare)
        let e2 = b;
        if b > d {
            e2 = r3_lcpk(c);
        }
        if e2 < b {
            if e2 < d {
                return r3_halt(R3_HALT + 22);
            }
            let l2 = r3_new_leaf(vl);
            let nb2 = r3_new_branch2(e2, r3_nib(c, e2), c, r3_knib(e2), l2);
            r3_wd = 1;
            r3_wset(loc, nb2);
            r3_mark(r3_np);
            return 0;
        }
        if k == R3Kind.Stub {
            if stubs == 0 {
                r3_err = R3Err.Stub;
                return r3_halt(R3_HALT + R3Err.Stub);
            }
            r3_sloc = loc;
            return c;
        }
        if b >= 64 || c >= R3_PU - 16 {
            return r3_halt(R3_HALT + 23);
        }
        let i = (r3_kw[b >> 4] >> (60 - ((b & 15) << 2))) & 15;
        let p = r3_np;
        if p >= R3_PATH - 1 {
            return r3_halt(R3_HALT);
        }
        r3_pb[p] = c;
        r3_pi[p] = i;
        r3_pl[p] = loc;
        r3_np = p + 1;
        loc = (c << 4) + R3_W_KID + i;
        d = b + 1;
    }
    return r3_halt(R3_HALT + 24);
}

// ---- hot leaves: written more than once in a block (or hot in the block
// before), so hash-ahead passes would rehash them and their paths every pass.
// A hot leaf is listed once per block; its later writes mark nothing, a
// pass that meets it leaves it, and the close walks every listed key and
// marks its path, so it and its path are hashed once, at the close ----
// A leaf's header bits 24..31 hold the block (r3_cur & 255) of its last
// write, 32..39 its writes in that block (bits a branch uses for b and its
// reference's length, which a leaf has not).

// The close number is 8 bits, so a leaf last written 256 closes ago looks
// written this close: its count goes on only while it is listed this close
// (R3_H_HL, set when r3_written lists it, cleared by the close's walk of
// the list), else it starts again at 1 and its write marks its path.
const R3_H_HL = 1099511627776;   // leaf header bit 40: listed in this close's hot leaves

// The close count (r3_cur) and its low 8 bits, the header's close number:
// an equality of two close numbers says the closes agree mod 256, so alone
// it decides nothing (tl0c/units.tl, 147); R3_H_HL decides.
unit R3Close;
unit R3Cl8 = R3Close & 255;

@total fn r3_heat(l: u64) -> u64 {
    let ln = r3_nd(l);
    let h = load64(ln);
    let ep: R3Cl8 = (h >> 24) & 255;
    let cnt = (h >> 32) & 255;
    let cur = r3_cur & 255;
    if ep == cur && (cnt < 2 || (h & R3_H_HL) != 0 || r3_canary == 22) {
        if cnt < 255 {
            cnt = cnt + 1;
        }
    } else if ep == ((cur + 255) & 255) && cnt >= 2 {
        cnt = 2;
    } else {
        cnt = 1;
    }
    store64(ln, (h & not(65535 << 24)) | (cur << 24) | (cnt << 32));
    // 2: hot from this write on (listed now), 1: hot and listed, 0: cold
    if cnt == 2 {
        return 2;
    }
    if cnt > 2 {
        return 1;
    }
    return 0;
}

// The hot leaves written this block (their root block and key), whose
// later writes mark nothing: the close walks each key again and marks its
// path then, once, so no hash-ahead pass visits or hashes it.
const R3_HLCAP = 262144;
var r3_hlrb: [u64; 262144];
var r3_hlk: [u64; 1048576];
@range(262144) var r3_nhl: u64;
var r3_hlfull: u64;

// After the walk wrote leaf l (key r3_kw) of root block rb: its path's
// marks, or none when it is hot (listed the first time).
@insns(5900)
@refines(rh_ref_write, rh_abs) @total fn r3_written(rb: u64, l: u64) -> u64 {
    let h = r3_heat(l);
    if r3_nohot == 1 || h == 0 {
        return r3_mark(r3_np);
    }
    if r3_hlfull == 1 {
        return r3_mark(r3_np);
    }
    if h == 2 {
        let n = r3_nhl;
        if n >= R3_HLCAP {
            // the list is full: this block's writes mark as cold ones do,
            // and no pass leaves a hot leaf
            r3_hlfull = 1;
            return r3_mark(r3_np);
        }
        r3_hlrb[n] = rb;
        let hn = r3_nd(l);
        store64(hn, load64(hn) | R3_H_HL);
        r3_hlk[(n << 2)] = r3_kw[0];
        r3_hlk[(n << 2) + 1] = r3_kw[1];
        r3_hlk[(n << 2) + 2] = r3_kw[2];
        r3_hlk[(n << 2) + 3] = r3_kw[3];
        r3_nhl = n + 1;
        // its path as it is now is marked once, in case an earlier pass
        // left it clean (the close's walk marks it again where it moved)
        return r3_mark(r3_np);
    }
    return 0;
}

// The close: every listed hot leaf's current path marked (a leaf gone, or a
// path ending at a stub or another leaf, needs nothing: its change marked).
@refines(rh_ref_close, rh_abs) @total fn r3_hot_mark_all() -> u64 {
    let n = r3_nhl;
    let i = 0;
    while i < n && i < R3_HLCAP fuel 262144 {
        if r3_canary != 8 {
            r3_kw[0] = r3_hlk[(i << 2)];
            r3_kw[1] = r3_hlk[(i << 2) + 1];
            r3_kw[2] = r3_hlk[(i << 2) + 2];
            r3_kw[3] = r3_hlk[(i << 2) + 3];
            r3_walk_mark(r3_hlrb[i]);
        }
        i = i + 1;
    }
    r3_nhl = 0;
    r3_hlfull = 0;
    return 0;
}

// Mark the path to the leaf of key r3_kw in the trie of root block rb, if
// that leaf is there.
@halts("unreviewed") fn r3_walk_mark(rb: u64) -> u64 {
    r3_np = 0;
    let n0 = r3_knib(0);
    r3_push(rb, n0, 0);
    let loc = r3_cloc(rb, n0);
    let d = 1;
    let it = 0;
    while it < 70 fuel 70 {
        it = it + 1;
        let c = r3_wget(loc);
        if c == 0 || c == R3_LZ {
            return 0;
        }
        let cn = r3_nd(c);
        let hd = load64(cn);
        let k = R3Kind(hd & 255);
        if k == R3Kind.Leaf || k == R3Kind.Long {
            if r3_keq(c) == 1 {
                // no longer listed: the next close's writes count afresh
                store64(cn, hd & not(R3_H_HL));
                return r3_mark(r3_np);
            }
            return 0;
        }
        if k != R3Kind.Branch {
            return 0;
        }
        let b = (hd >> 24) & 255;
        if b >= 64 || (b > d && r3_lcpk(c) < b) {
            return 0;
        }
        let i = r3_knib(b);
        r3_push(c, i, loc);
        loc = r3_cloc(c, i);
        d = b + 1;
    }
    return r3_halt(R3_HALT + 51);
}

@refines(rh_ref_pass, rh_abs) @total fn r3_hot(h: u64) -> u64 {
    if ((h >> 24) & 255) == (r3_cur & 255) && ((h >> 32) & 255) >= 2 && ((h & R3_H_HL) != 0 || r3_canary == 22) {
        return 1;
    }
    return 0;
}

var r3_nhot: u64;         // hot leaves the hash-ahead passes left to the close

// Delete key r3_kw from the trie of root block rb: 0 when done (or absent),
// or the stub to reveal first.
@halts("unreviewed") fn r3_walk_del(rb: u64) -> u64 {
    r3_np = 0;
    r3_wd = 0;
    let n0 = r3_knib(0);
    r3_push(rb, n0, 0);
    let loc = r3_cloc(rb, n0);
    let d = 1;
    let it = 0;
    while it < 70 fuel 70 {
        it = it + 1;
        let c = r3_wget(loc);
        if c == R3_LZ {
            r3_sloc = loc;
            r3_sld = d;
            return R3_LZ;
        }
        if c == 0 {
            return 0;
        }
        let hd = load64(r3_nd(c));
        let k = R3Kind(hd & 255);
        if k == R3Kind.Leaf || k == R3Kind.Long {
            if r3_keq(c) == 0 {
                return 0;
            }
            r3_free(c);
            r3_wd = 18446744073709551615;
            if r3_np <= 1 || r3_np >= R3_PATH {
                r3_wset(loc, 0);
                r3_mark(r3_np);
                return 0;
            }
            let q = r3_np;
            let p = r3_pb[q - 1];
            // (written out: no calls on the walk's path)
            if p >= R3_PU - 16 {
                return r3_halt(R3_HALT);
            }
            r3_pw[(p << 4) + R3_W_KID + (r3_pi[q - 1] & 15)] = 0;
            let ph = r3_pw[p << 4] | R3_H_RP;
            r3_pw[p << 4] = ph;
            let kn = 0;
            let last = 16;
            let jj = 0;
            while jj < 16 fuel 16 {
                if r3_pw[(p << 4) + R3_W_KID + jj] != 0 {
                    kn = wadd(kn, 1);
                    last = jj;
                }
                jj = jj + 1;
            }
            let j = 16;
            if kn == 1 {
                j = last;
            }
            if j < 16 {
                // collapse: p's only child takes p's place (a lazy one made
                // a stub first: its reference changes with its depth)
                let rest = r3_child(p, j);
                if rest == R3_LZ {
                    rest = r3_lazy_mat(r3_cloc(p, j), p, wadd(r3_b(p), 1), j);
                }
                let ploc = r3_pl[q - 1];
                r3_wset(ploc, rest);
                r3_free(p);
                r3_mark(q - 1);
                return 0;
            }
            // a size down when the smaller one keeps two free slots (so
            // a child added and removed again resizes nothing)
            let pu = (ph >> 12) & 7;
            if pu == 0 {
                pu = 6;
            }
            let nu = 6;
            if kn <= 2 {
                nu = 3;
            } else if kn <= 6 {
                nu = 4;
            } else if kn <= 10 {
                nu = 5;
            }
            if nu < pu {
                r3_pb[q - 1] = r3_bresize(p, r3_pl[q - 1], nu);
            }
            r3_mark(q);
            return 0;
        }
        if k != R3Kind.Branch && k != R3Kind.Stub {
            return r3_halt(R3_HALT + 25);
        }
        let b = (hd >> 24) & 255;
        if b > d && r3_lcpk(c) < b {
            return 0;
        }
        if k == R3Kind.Stub {
            r3_sloc = loc;
            return c;
        }
        if b >= 64 || c >= R3_PU - 16 {
            return r3_halt(R3_HALT + 26);
        }
        let i = (r3_kw[b >> 4] >> (60 - ((b & 15) << 2))) & 15;
        let p = r3_np;
        if p >= R3_PATH - 1 {
            return r3_halt(R3_HALT);
        }
        r3_pb[p] = c;
        r3_pi[p] = i;
        r3_pl[p] = loc;
        r3_np = p + 1;
        loc = (c << 4) + R3_W_KID + i;
        d = b + 1;
    }
    return r3_halt(R3_HALT + 27);
}

// The leaf of key r3_kw in the trie of root block rb: its id (0: absent),
// or (stub id) + R3_PU when a stub must be revealed first.
@halts("unreviewed") fn r3_walk_get(rb: u64) -> u64 {
    let loc = r3_cloc(rb, r3_knib(0));
    let d = 1;
    let it = 0;
    while it < 70 fuel 70 {
        it = it + 1;
        let c = r3_wget(loc);
        if c == R3_LZ {
            r3_sloc = loc;
            r3_sld = d;
            return wadd(R3_LZ, R3_PU);
        }
        if c == 0 {
            return 0;
        }
        let k = r3_kind(c);
        if k == R3Kind.Leaf || k == R3Kind.Long {
            if r3_keq(c) == 1 {
                return c;
            }
            return 0;
        }
        let b = r3_b(c);
        if b > d && r3_lcpk(c) < b {
            return 0;
        }
        if k == R3Kind.Stub {
            r3_sloc = loc;
            return wadd(c, R3_PU);
        }
        if b >= 64 {
            return r3_halt(R3_HALT + 28);
        }
        loc = r3_cloc(c, r3_knib(b));
        d = b + 1;
    }
    return r3_halt(R3_HALT + 29);
}

// ---- the provider seam ----

// r3_okb: the owner's key bytes (or unused for the account trie: owner 0).
@total fn r3_rb_okb(rb: u64) -> u64 {
    r3_kstore(rb, bufaddr(r3_okb));
    return 0;
}

// 0 for the account trie, 1 for a storage trie (its owner in r3_okb).
@total fn r3_st(rb: u64) -> u64 {
    if rb == 1 {
        return 0;
    }
    return 1;
}

// A node from the summary in r3_sb (EMPTY: 0); the key words come from it.
@halts("unreviewed") fn r3_from_sum(kind: R3Sum) -> u64 {
    if kind == R3Sum.Empty {
        return 0;
    }
    r3_kload(bufaddr(r3_sb), 0);
    if kind == R3Sum.Leaf {
        let vl = pf_r64(bufaddr(r3_sb), R3_SB, 88);
        if vl > R3_VMAX || vl == 0 {
            r3_err = R3Err.Prov;
            return r3_halt(R3_HALT + R3Err.Prov);
        }
        rlp_copy_from(bufaddr(r3_vb), 256, 0, bufaddr(r3_sb), R3_SB, 96, vl);
        return r3_new_leaf(vl);
    }
    if kind != R3Sum.Node {
        r3_err = R3Err.Prov;
        return r3_halt(R3_HALT + R3Err.Prov);
    }
    let b = pf_r64(bufaddr(r3_sb), R3_SB, 32);
    let bl = pf_r64(bufaddr(r3_sb), R3_SB, 40);
    if b >= 64 || bl > 33 || bl == 0 {
        r3_err = R3Err.Prov;
        return r3_halt(R3_HALT + R3Err.Prov);
    }
    let id = r3_new(R3Kind.Stub);
    r3_kset(id);
    r3_hset(id, 24, 255, b);
    r3_hset(id, 32, 255, bl);
    rlp_copy_from(r3_pool(), R3_PB, r3_bo(id, 40), bufaddr(r3_sb), R3_SB, 48, bl);
    return id;
}

// Insert the n leaves in r3_lvb into the trie of rb (no stubs may be met).
@halts("unreviewed") fn r3_put_leaves(rb: u64, n: u64) -> u64 {
    if n > R3_LVCAP {
        r3_err = R3Err.Leaves;
        return r3_halt(R3_HALT + R3Err.Leaves);
    }
    let i = 0;
    while i < n && i < R3_LVCAP fuel 4096 {
        let e = i * R3_LE;
        r3_kload(mpt_sl(bufaddr(r3_lvb), 917504, e, 32), 0);
        let vl = pf_r64(bufaddr(r3_lvb), 917504, e + 32);
        if vl > R3_VMAX || vl == 0 {
            r3_err = R3Err.Prov;
            return r3_halt(R3_HALT + R3Err.Prov);
        }
        rlp_copy_from(bufaddr(r3_vb), 256, 0, bufaddr(r3_lvb), 917504, e + 40, vl);
        let g = r3_walk_put(rb, vl, 0);
        let gi = 0;
        while g == R3_GROW && gi < 4 fuel 4 {
            r3_grow();
            g = r3_walk_put(rb, vl, 0);
            gi = gi + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The key whose first d nibbles are node id's (or r3_kw's when id is 0),
// nibble d - 1 set to x when x < 16, as bytes in r3_kb.
@total fn r3_prefix_kb(id: u64, d: u64, x: u64) -> u64 {
    if id == 0 {
        let j = 0;
        while j < 4 fuel 4 {
            pf_w64(bufaddr(r3_kb), 32, (j << 3), bswap(r3_kw[j]));
            j = j + 1;
        }
    } else {
        r3_kstore(id, bufaddr(r3_kb));
    }
    if x < 16 && d >= 1 && d <= 64 {
        let p = (d - 1) / 2;
        let old = r3_kb[p];
        if (d - 1) % 2 == 0 {
            r3_kb[p] = (old & 15) | (x << 4);
        } else {
            r3_kb[p] = (old & 240) | x;
        }
    }
    return 0;
}

// The key and value being written, kept across a load or a reveal (which
// write their own into r3_kw and r3_vb).
var r3_kws: [u64; 4];
var r3_vbs: [u8; 256];

@total fn r3_save() -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        r3_kws[j] = r3_kw[j];
        j = j + 1;
    }
    rlp_copy_from(bufaddr(r3_vbs), 256, 0, bufaddr(r3_vb), 256, 0, 256);
    return 0;
}

@total fn r3_restore() -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        r3_kw[j] = r3_kws[j];
        j = j + 1;
    }
    rlp_copy_from(bufaddr(r3_vb), 256, 0, bufaddr(r3_vbs), 256, 0, 256);
    return 0;
}

// Load slot n of root block rb from the provider (it was never loaded).
@total fn r3_load_slot(rb: u64, n: u64) -> u64 {
    if n >= 16 {
        return 0;
    }
    r3_save();
    r3_rb_okb(rb);
    r3_prefix_kb(0, 1, n);
    let kind = R3Sum(r3p_sum(r3_st(rb), bufaddr(r3_okb), bufaddr(r3_kb), 1, bufaddr(r3_sb)));
    r3_s(rb, R3_W_LD, r3_g(rb, R3_W_LD) | (1 << n));
    if kind == R3Sum.Leaves {
        let cnt = r3p_leaves(r3_st(rb), bufaddr(r3_okb), bufaddr(r3_kb), 1, bufaddr(r3_lvb), R3_LVCAP);
        r3_put_leaves(rb, cnt);
    } else {
        let c = r3_from_sum(kind);
        r3_setchild(rb, n, c);
    }
    r3_markc(rb, n);
    r3_restore();
    return 0;
}

// Reveal stub s of the trie of root block rb (its children from the
// provider; R3_LZ: the lazy child the walk met, made a stub first), found
// by the walk at pool word r3_sloc: a branch takes its
// place (a stub is one unit, a branch six), with the stub's header, sample
// and reference, and the stub is freed.
var r3_sloc: u64;         // the pool word holding the stub a walk returned
var r3_sld: u64;          // its depth, when it is a lazy child (R3_LZ)

@halts("unreviewed") fn r3_reveal(rb: u64, s1: u64) -> u64 {
    // a lazy child (the walk's key's first r3_sld nibbles) a stub first
    let s0 = s1;
    if s1 == R3_LZ {
        s0 = r3_lazy_mat(r3_sloc, 0, r3_sld, 16);
    }
    let b = r3_b(s0);
    let loc = r3_sloc;
    if b >= 64 || r3_kind(s0) != R3Kind.Stub || r3_wget(loc) != s0 {
        return r3_halt(R3_HALT + 30);
    }
    r3_save();
    r3_rb_okb(rb);
    // the branch now, so r3_put_leaves can walk into it: words 0..9 (the
    // header, the sample, the reference) as the stub's, kind branch, dirty
    let s = r3_alloc(6);
    let j = 0;
    while j < 10 fuel 10 {
        r3_s(s, j, r3_g(s0, j));
        j = j + 1;
    }
    r3_hset(s, 0, 255, R3Kind.Branch);
    r3_hset(s, 8, 1, 1);
    r3_nk[R3Kind.Branch] = wadd(r3_nk[R3Kind.Branch], 1);
    r3_wset(loc, s);
    r3_free(s0);
    let lzm = 0;
    let i = 0;
    while i < 16 fuel 16 {
        r3_prefix_kb(s, b + 1, i);
        let kind = R3Sum(r3p_sum(r3_st(rb), bufaddr(r3_okb), bufaddr(r3_kb), b + 1, bufaddr(r3_sb)));
        if kind == R3Sum.Leaves {
            // the walk puts the first one in s's child i (r3_kid_ins: s has
            // room for 16), the rest under it
            let cnt = r3p_leaves(r3_st(rb), bufaddr(r3_okb), bufaddr(r3_kb), b + 1, bufaddr(r3_lvb), R3_LVCAP);
            r3_put_leaves(rb, cnt);
        } else if kind == R3Sum.Node && pf_r64(bufaddr(r3_sb), R3_SB, 32) == b + 1 && pf_r64(bufaddr(r3_sb), R3_SB, 40) == 33 {
            // a branch right below s: its reference (s's own for it, with
            // no extension between) in s's slot and no node (r3_lazy_mat)
            r3_kid_ins(s, i, R3_LZ);
            rlp_copy_from(bufaddr(r3_lzr), 528, 33 * i, bufaddr(r3_sb), R3_SB, 48, 33);
            lzm = lzm | (1 << i);
            r3_s(R3_LZ, 0, R3Kind.Lazy);
            r3_nlazy = wadd(r3_nlazy, 1);
        } else {
            let x = r3_from_sum(kind);
            if x != 0 {
                r3_kid_ins(s, i, x);
            }
            r3_markc(s, i);
        }
        i = i + 1;
    }
    // the lazy children's references into their slots (packed now)
    r3_repack(s);
    let li = 0;
    while li < 16 fuel 16 {
        if ((lzm >> li) & 1) == 1 {
            r3_setcref(s, li, bufaddr(r3_lzr), 528, 33 * li, 33);
        }
        li = li + 1;
    }
    // the smallest size that holds its children
    let nu = r3_ufor(r3_pc16(r3_kids(r3_bo(s, 0))));
    if nu < 6 {
        r3_bresize(s, loc, nu);
    }
    r3_reveals = wadd(r3_reveals, 1);
    r3_restore();
    return 0;
}

var r3_reveals: u64;
var r3_lzr: [u8; 528];    // a reveal's lazy children's references (33 bytes at 33 i)
var r3_nlazy: u64;        // lazy children made (r3_wstat 22: made, not yet asked for again)

// The lazy child at pool word loc (a branch's child word), at depth d (its
// first d nibbles node pid's key's, or r3_kw's when pid is 0, nibble d - 1
// set to x when x < 16), made a stub: its branch is at depth d (a lazy
// child has no extension), its reference the one its parent holds, and its
// sample that prefix (a stub reads only its sample's first b nibbles: the
// extension, the reveal's prefixes, a bucket record's key). The stub's id,
// its parent's reference made at depth d; nothing else changes.
@halts("unreviewed") fn r3_lazy_mat(loc: u64, pid: u64, d: u64, x: u64) -> u64 {
    if r3_wget(loc) != R3_LZ || d < 1 || d > 63 || loc < 16 * 16 + R3_W_KID {
        return r3_halt(R3_HALT + 55);
    }
    let p = (loc - R3_W_KID) >> 4;
    let i = (loc - R3_W_KID) & 15;
    let rl = r3_crl(p, i);
    if rl != 33 || r3_kind(p) != R3Kind.Branch {
        return r3_halt(R3_HALT + 55);
    }
    let s = r3_new(R3Kind.Stub);
    let j = 0;
    while j < 4 fuel 4 {
        let w = r3_kw[j];
        if pid != 0 {
            w = r3_g(pid, 1 + j);
        }
        if x < 16 && ((d - 1) >> 4) == j && r3_canary != 20 {
            let sh = 60 - (((d - 1) & 15) << 2);
            w = (w & not(15 << sh)) | (x << sh);
        }
        r3_s(s, 1 + j, w);
        j = j + 1;
    }
    r3_hset(s, 16, 255, d);
    r3_hset(s, 24, 255, d);
    r3_hset(s, 32, 255, 33);
    rlp_copy_from(r3_pool(), R3_PB, r3_bo(s, 40), r3_pool(), R3_PB, r3_crb(p, i) + 1, 33);
    r3_wset(loc, s);
    r3_nlazy = wsub(r3_nlazy, 1);
    return s;
}

// Slot n of rb is loaded (from the provider the first time).
@total fn r3_need_slot(rb: u64, n: u64) -> u64 {
    if n >= 16 {
        return 0;
    }
    if ((r3_g(rb, R3_W_LD) >> n) & 1) == 0 {
        r3_load_slot(rb, n);
    }
    return 0;
}

// Put / delete / get with reveals. The key is r3_kw (put: value r3_vb).
@halts("unreviewed") fn r3_put(rb: u64, vl: u64) -> u64 {
    r3_need_slot(rb, r3_knib(0));
    let it = 0;
    while it < 70 fuel 70 {
        let s = r3_walk_put(rb, vl, 1);
        if s == 0 {
            return 0;
        }
        if s == R3_GROW {
            r3_grow();
        } else {
            r3_reveal(rb, s);
        }
        it = it + 1;
    }
    return r3_halt(R3_HALT + 31);
}

@halts("unreviewed") fn r3_del(rb: u64) -> u64 {
    r3_need_slot(rb, r3_knib(0));
    let it = 0;
    while it < 70 fuel 70 {
        let s = r3_walk_del(rb);
        if s == 0 {
            return 0;
        }
        r3_reveal(rb, s);
        it = it + 1;
    }
    return r3_halt(R3_HALT + 32);
}

@halts("unreviewed") fn r3_get(rb: u64) -> u64 {
    r3_need_slot(rb, r3_knib(0));
    let it = 0;
    while it < 70 fuel 70 {
        let s = r3_walk_get(rb);
        if s < R3_PU {
            return s;
        }
        r3_reveal(rb, s - R3_PU);
        it = it + 1;
    }
    return r3_halt(R3_HALT + 33);
}

// Free the subtrie at c (iteratively).
const R3_SCAP = 4194304;
var r3_stn: [u64; 4194304];
var r3_std: [u64; 4194304];

@total fn r3_free_tree(c: u64) -> u64 {
    if c == 0 {
        return 0;
    }
    let sp = 0;
    r3_stn[0] = c;
    sp = 1;
    let it = 0;
    while sp > 0 && sp < R3_SCAP && it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        sp = sp - 1;
        let n = r3_stn[sp];
        let k = r3_kind(n);
        if k == R3Kind.Branch {
            let i = 0;
            while i < 16 fuel 16 {
                let ch = r3_child(n, i);
                if ch == R3_LZ {
                    // no node
                    r3_nlazy = wsub(r3_nlazy, 1);
                } else if ch != 0 && sp < R3_SCAP - 1 {
                    r3_stn[sp] = ch;
                    sp = sp + 1;
                }
                i = i + 1;
            }
        }
        r3_free(n);
    }
    return 0;
}

// ---- hashing: messages, batches, flush ----

// A batch is R3_MN messages: 512 keeps a chunk's messages (R3_MN x R3_MS
// = 320 KiB) and its branches' lines (R3_MN x 768) within a core's L2
// between the encode, the hash and the reference stores; at 4096 every
// step of a chunk went to L3 (cpu_us_tx -9% on the dev Hand at 512).
const R3_MS = 640;
const R3_MN = 512;
const R3_MBB = 327680;
var r3_mb: [u8; 2621440];
var r3_msrc: [u64; 4096];
var r3_mlen: [u64; 4096];
var r3_mdst: [u64; 4096];
var r3_mdg: [u8; 131072];
var r3_hsrc: [u64; 4096];
var r3_hlen: [u64; 4096];
var r3_hdst: [u64; 4096];
var r3_mid: [u64; 4096];  // the node of message j
var r3_mof: [u64; 4096];  // its first byte in r3_mb
@range(4096) var r3_mn: u64;
var r3_nhash: Len;

// The hex-prefix string of nibbles [s, e) of node id's key at buf[off..]:
// its length.
@span(buf, cap) fn r3_hp(buf: u64, cap: u64, off: Off, id: u64, s: u64, e: u64, leaf: u64) -> u64 {
    if s > e || e > 64 {
        return r3_halt(R3_HALT + 34);
    }
    let n = e - s;
    let fl = 0;
    if leaf == 1 {
        fl = 2;
    }
    let o = 1;
    let i = s;
    if (n & 1) == 1 {
        r3_hpb[0] = ((fl + 1) << 4) | r3_nib(id, s);
        i = wadd(s, 1);
    } else {
        r3_hpb[0] = fl << 4;
    }
    while i < 63 && i + 1 < e && o < 34 fuel 34 {
        r3_hpb[o] = (r3_nib(id, i) << 4) | r3_nib(id, i + 1);
        o = o + 1;
        i = i + 2;
    }
    return rlp_put_bytes_s(buf, cap, off, bufaddr(r3_hpb), o);
}

// A reference's 33 bytes s -> d: four words then a byte, front to back,
// which is vcopy's two overlapping ymm chunks when d is before s or 33
// bytes or more past it (wsub(d, s) >= 33).
@total @span(d, 33, s, 33) fn r3_cp33(d: u64, s: u64) -> u64 {
    if wsub(d, s) >= 33 {
        vcopy(d, s, 33);
        return 0;
    }
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    store8(d + 32, load8(s + 32));
    return 0;
}

// Copy branch id's own reference (bref, at byte 40) to buf[off ..]: its
// length. (Five word stores: up to 7 bytes past the reference are scratch
// the message's next item overwrites; callers leave 8 bytes of room.)
@insns(310)
@span(buf, cap) fn r3_putref(buf: u64, cap: u64, off: Off, id: u64) -> u64 {
    let l = (r3_g(id, 0) >> 32) & 255;
    if l == 0 || l > 33 || off > cap || cap - off < 40 {
        return r3_halt(R3_HALT + 35);
    }
    pf_w64(buf, cap, off, r3_g(id, 5));
    pf_w64(buf, cap, off + 8, r3_g(id, 6));
    pf_w64(buf, cap, off + 16, r3_g(id, 7));
    pf_w64(buf, cap, off + 24, r3_g(id, 8));
    pf_w64(buf, cap, off + 32, r3_g(id, 9));
    return l;
}

// The pool byte of child i's reference in branch (or root block) p.
// (The slot's popcount is written out here and in r3_collect_run: a call
// a reference costs more than the reference.)
@halts("unreviewed") fn r3_crb(p: u64, i: u64) -> u64 {
    if i >= 16 || p >= R3_PU - 16 {
        return r3_halt(R3_HALT);
    }
    let hd = r3_pw[p << 4];
    if ((hd >> (48 + i)) & 1) == 0 {
        // a slot not packed (no repack since the child came)
        return r3_halt(R3_HALT + 57);
    }
    let x = (hd >> 48) & wsub(1 << i, 1);
    x = wsub(x, (x >> 1) & 0x5555);
    x = (x & 0x3333) + ((x >> 2) & 0x3333);
    x = (x + (x >> 4)) & 0x0F0F;
    let s = (x + (x >> 8)) & 15;
    return (p << 7) + R3_B_REFS + ((s << 5) + (s << 1));
}

// The length of child i's reference held in p (0: none yet).
@total fn r3_crl(p: u64, i: u64) -> u64 {
    return pf_r8(r3_pool(), R3_PB, r3_crb(p, i));
}

// Copy child i's reference held in p to buf[off ..]: its length (up to 7
// scratch bytes past it, as r3_putref).
@span(buf, cap) fn r3_putcref(buf: u64, cap: u64, off: Off, p: u64, i: u64) -> u64 {
    let src = mpt_sl(r3_pool(), R3_PB, r3_crb(p, i), 40);
    let dst = mpt_sl(buf, cap, off, 40);
    let l = load8(src);
    if l == 0 || l > 33 {
        return r3_halt(R3_HALT + 35);
    }
    r3_cp33(dst, src + 1);
    return l;
}

// Set child i's reference in p: l bytes at src[so ..] (sn-byte span).
@span(src, sn) fn r3_setcref(p: u64, i: u64, src: u64, sn: u64, so: u64, l: u64) -> u64 {
    if l > 33 {
        return r3_halt(R3_HALT + 35);
    }
    let at = r3_crb(p, i);
    pf_w8(r3_pool(), R3_PB, at, l);
    rlp_copy_from(r3_pool(), R3_PB, at + 1, src, sn, so, l);
    return 0;
}

// Wrap the payload at buf[p0 .. p0 + pl) as a list whose header ends at p0:
// the message's first byte.
// (A trie node's payload is under 64 KiB: one, two or three header bytes,
// written in place.)
@span(buf, cap) fn r3_wrap(buf: u64, cap: u64, p0: u64, pl: u64) -> u64 {
    if p0 < 3 || p0 > cap || pl > 65535 {
        return r3_halt(R3_HALT + 36);
    }
    let w = mpt_sl(buf, cap, p0 - 3, 3);
    if pl <= 55 {
        store8(w + 2, 0xc0 + pl);
        return p0 - 1;
    }
    if pl < 256 {
        store8(w + 1, 0xf8);
        store8(w + 2, pl);
        return p0 - 2;
    }
    store8(w, 0xf9);
    store8(w + 1, pl >> 8);
    store8(w + 2, pl & 255);
    return p0 - 3;
}

// Message bodies at buf[base ..] (base: a 640-byte slot): the first byte
// (header included) is returned, the length through r3_ml1.
var r3_ml1: u64;

// leaf id at depth d: the key's bytes are stored whole (4 words) so its
// path's bytes land in place, then the hex-prefix byte, the string headers
// and the value (whole words) around them. base: a 640-byte slot.
@span(buf, cap) fn r3_leaf_msg(buf: u64, cap: u64, base: u64, id: u64, d: u64) -> u64 {
    if d > 64 {
        return r3_halt(R3_HALT + 37);
    }
    if r3_lmj != 0 {
        let rv = r3_lmj_call(mpt_sl(r3_pool(), R3_PB, r3_bo(id, 0), 96), mpt_sl(buf, cap, base, 640), d);
        if rv != 0 {
            r3_ml1 = rv >> 16;
            return base + (rv & 255);
        }
    }
    return r3_leaf_loop(buf, cap, base, id, d);
}

// The same message in tl (any leaf).
@insns(1040)
@span(buf, cap) fn r3_leaf_loop(buf: u64, cap: u64, base: u64, id: u64, d: u64) -> u64 {
    if d > 64 {
        return r3_halt(R3_HALT + 37);
    }
    let w = mpt_sl(buf, cap, base, 640);
    let ln = r3_nd(id);
    let h = load64(ln);
    let vl = (h >> 48) & 65535;
    if vl > R3_VMAX || vl == 0 {
        return r3_halt(R3_HALT + 37);
    }
    let n = 64 - d;
    // the path's bytes: key bytes a .. 32, after one hex-prefix byte
    let a = d >> 1;
    let fb = 32;
    if (n & 1) == 1 {
        a = (d + 1) >> 1;
        fb = 48 | r3_nib(id, d);
    }
    let hl = 1 + (32 - a);
    // key bytes 0..32 at 80 - a .. so byte a lands at 80
    let ko = 80 - a;
    store64(w + ko, bswap(load64(ln + 8)));
    store64(w + ko + 8, bswap(load64(ln + 16)));
    store64(w + ko + 16, bswap(load64(ln + 24)));
    store64(w + ko + 24, bswap(load64(ln + 32)));
    store8(w + 79, fb);
    // the hex-prefix string's header (a lone byte under 0x80 is itself)
    let ps = 79;
    if hl > 1 {
        ps = 78;
        store8(w + 78, 0x80 + hl);
    }
    // the value string
    let vo = 80 + (32 - a);
    let vs = vo;
    if vl == 1 && load8(ln + 40) < 0x80 {
        vs = vo;
    } else if vl <= 55 {
        store8(w + vo, 0x80 + vl);
        vs = vo + 1;
    } else {
        store8(w + vo, 0xb8);
        store8(w + vo + 1, vl);
        vs = vo + 2;
    }
    let k = 0;
    while k * 8 < vl && k < 22 fuel 22 {
        store64(w + vs + (k << 3), load64(ln + 40 + (k << 3)));
        k = k + 1;
    }
    let pl = (vs + vl) - ps;
    let s = r3_wrap(buf, cap, base + ps, pl);
    r3_ml1 = wadd(pl, wsub(base + ps, s));
    return s;
}

// ---- a leaf's message as generated code ----
//
// r3_lmj(ln | d << 56, w): the leaf at ln (its first 96 bytes: header, key,
// 56 bytes of value) at depth d, into the 640-byte message slot w, as
// r3_leaf_loop lays it out, for the usual leaf: d <= 62 (a path of two
// nibbles or more) and a value of 2..55 bytes. It stores the key's 4 words
// (byte swapped) so key byte a = (d + 1) / 2 lands at w + 80, the
// hex-prefix byte at w + 79 (20, or 3 and the key's nibble d when d is
// odd: the low nibble of the key byte the store left there), the path
// string's header a1 - a at w + 78, the value's header 80 + vl at w + 112 -
// a and the value as 7 whole words after it (bytes past vl are scratch),
// then the list header (c0 + len, or f8 len) before w + 78, and returns
// (length << 16) | the first byte's offset (77 or 76); any other leaf
// returns 0 and r3_leaf_loop encodes it. It reads only ln[0, 96) and
// writes only w[49, 169) (a <= 31). Registers: rdi ln (d in its top byte
// until the entry splits it off), rsi w, rdx w - a, rcx and rax scratch.
// Built with r3_bmj, called only through r3_lmj_call; store/drivers/
// r3_bmj_dst.tl checks it against r3_leaf_loop (canaries 17 and 18 plant
// a wrong hex-prefix nibble and a value one byte off).
var r3_lmj: u64;          // its entry (0: not built; r3_leaf_loop then)

fn r3_lmj_build() -> u64 {
    let f = xj_begin();
    // rcx = d = rdi >> 56; rdi = ln; d > 62: fail
    xj_asm_rr64(XJ_MOV, 1, 7);
    xj_asm_sh64(XJ_SHR, 1, 56);
    xj_asm_sh64(XJ_SHL, 7, 8);
    xj_asm_sh64(XJ_SHR, 7, 8);
    xj_asm_cmpi64(1, 62);
    let f1 = xjk_fwd(0x87);
    // rax = vl; vl < 2 or vl > 55: fail
    xj_asm_m64(XJ_MOV + 2, 0, 7, 0);
    xj_asm_sh64(XJ_SHR, 0, 48);
    xj_asm_cmpi64(0, 2);
    let f2 = xjk_fwd(0x82);
    xj_asm_cmpi64(0, 55);
    let f3 = xjk_fwd(0x87);
    // rdx = w - a, a = (d + 1) >> 1; rcx = d & 1
    xj_asm_rr64(XJ_MOV, 2, 1);
    xj_asm_addi64(2, 1);
    xj_asm_sh64(XJ_SHR, 2, 1);
    xj_asm_rr64(XJ_MOV, 0, 6);
    xj_asm_rr64(XJ_SUB, 0, 2);
    xj_asm_rr64(XJ_MOV, 2, 0);
    xj_alui64(4, 1, 1);
    // the key's words, byte swapped, at w - a + 80
    let k = 0;
    while k < 4 fuel 4 {
        xj_asm_m64(XJ_MOV + 2, 0, 7, 8 + (k << 3));
        xj_asm_bswap64(0);
        xj_asm_m64(XJ_MOV, 0, 2, 80 + (k << 3));
        k = k + 1;
    }
    // the hex-prefix byte: 3 and the key's nibble d (odd d), else 20
    xj_asm_test64(1, 1);
    let je = xjk_fwd(0x84);
    xj_b(0x0f); xj_b(0xb6); xj_modrm_m(0, 6, 79);
    if r3_canary != 17 {
        xj_alui64(4, 0, 15);
    }
    xj_asm_ori64(0, 0x30);
    xj_b(0x88); xj_modrm_m(0, 6, 79);
    let jd = xjk_fwd5(0xe9);
    xjk_land(je);
    xj_b(0xc6); xj_modrm_m(0, 6, 79); xj_b(0x20);
    xjk_land5(jd);
    // a1 - a = (w - a) - w + a1 at w + 78
    xj_asm_rr64(XJ_MOV, 0, 2);
    xj_asm_rr64(XJ_SUB, 0, 6);
    xj_asm_addi64(0, 0xa1);
    xj_b(0x88); xj_modrm_m(0, 6, 78);
    // rcx = vl; 80 + vl at w - a + 112, the value's 7 words after it
    xj_asm_m64(XJ_MOV + 2, 1, 7, 0);
    xj_asm_sh64(XJ_SHR, 1, 48);
    xj_asm_rr64(XJ_MOV, 0, 1);
    xj_asm_addi64(0, 0x80);
    xj_b(0x88); xj_modrm_m(0, 2, 112);
    let vo = 113;
    if r3_canary == 18 {
        vo = 114;
    }
    k = 0;
    while k < 7 fuel 7 {
        xj_asm_m64(XJ_MOV + 2, 0, 7, 40 + (k << 3));
        xj_asm_m64(XJ_MOV, 0, 2, vo + (k << 3));
        k = k + 1;
    }
    // rax = payload length = (w - a) - w + vl + 35
    xj_asm_rr64(XJ_MOV, 0, 2);
    xj_asm_rr64(XJ_SUB, 0, 6);
    xj_asm_rr64(XJ_ADD, 0, 1);
    xj_asm_addi64(0, 35);
    xj_asm_cmpi64(0, 55);
    let ja = xjk_fwd(0x87);
    // c0 + len at w + 77
    xj_asm_rr64(XJ_MOV, 1, 0);
    xj_asm_addi64(1, 0xc0);
    xj_b(0x88); xj_modrm_m(1, 6, 77);
    xj_asm_addi64(0, 1);
    xj_asm_sh64(XJ_SHL, 0, 16);
    xj_asm_ori64(0, 77);
    xj_asm_ret();
    // f8 len at w + 76
    xjk_land(ja);
    xj_b(0xc6); xj_modrm_m(0, 6, 76); xj_b(0xf8);
    xj_b(0x88); xj_modrm_m(0, 6, 77);
    xj_asm_addi64(0, 2);
    xj_asm_sh64(XJ_SHL, 0, 16);
    xj_asm_ori64(0, 76);
    xj_asm_ret();
    xjk_land(f1);
    xjk_land(f2);
    xjk_land(f3);
    xj_asm_rr32(XJ_XOR, 0, 0);
    xj_asm_ret();
    xj_end();
    return f;
}

@trusted("calls r3_lmj, generated once by r3_lmj_build in the process that starts r3 and never rewritten, only when it is not 0, with d below 256 in the top byte of the user address ln: it reads only ln[0, 96) and writes only w[49, 169), and returns 0 or len << 16 plus 76 or 77, the message being len bytes from there") @span(ln, 96, w, 640) fn r3_lmj_call(ln: u64, w: u64, d: u64) -> u64 {
    return rt_call2(r3_lmj, ln | ((d & 255) << 56), w);
}

// ---- a branch's message as generated code (x86-64, crypto/x86_jit.tl) ----
//
// r3_bmj(xn, w): xn a branch's 768-byte span, w a 640-byte message slot
// (payload from w + 8, as r3_branch_msg). When every child it holds has a
// 33-byte reference (a hash; the usual case), it writes the message: each
// child's 33 bytes as five 8-byte moves (the fifth overlapping the fourth)
// or 80 for an empty one, the empty value 80, then the list header before
// w + 8 (f8 len, or f9 len16: two children's references already make the
// payload 81 bytes or more), and returns (length << 16) | the first byte's
// offset in w (5 or 6). A child with a shorter (inline) reference, or a
// payload under 56 bytes (no child or one: a short list, whose header the
// long forms must never take), returns 0 and r3_branch_loop encodes it.
// It reads only xn[0, 768) and writes only w[5, 537) (payload at most 16 x
// 33 + 1 bytes from w + 8). Registers: rdi xn, rsi w, rdx the next payload
// byte, rcx the next reference (they are packed: one slot per child
// present, from xn + 216), rax scratch (all caller-saved). Built once in the process
// that starts r3, before the workers fork, and never rewritten; called
// only through r3_bmj_call. tests/store/r3_dst.sh checks it against the
// loop byte for byte (store/drivers/r3_bmj_dst.tl; canaries 15 and 16
// plant a wrong move and a wrong long-header threshold here).
var r3_bmj: u64;          // its entry (0: not built; r3_branch_loop then)
var r3_bmjf: [u64; 18];   // the forward jumps to its fail exit

fn r3_bmj_build() -> u64 {
    let f = xj_begin();
    r3_bmj_body();
    xj_asm_ret();
    // fail: xor eax, eax; ret
    let i = 0;
    while i < 17 fuel 17 {
        xjk_land(r3_bmjf[i]);
        i = i + 1;
    }
    xj_asm_rr32(XJ_XOR, 0, 0);
    xj_asm_ret();
    xj_end();
    return f;
}

// The encoder's body (rdi the node, rsi the slot): rax the result at its
// end, its declines the forward jumps in r3_bmjf[0..17) (the caller lands
// them).
fn r3_bmj_body() -> u64 {
    // lea rdx, [rsi + 8]; lea rcx, [rdi + 216] (the next reference: they
    // are packed, a slot per child present)
    xj_b(0x48); xj_b(0x8d); xj_modrm_m(2, 6, 8);
    xj_b(0x48); xj_b(0x8d); xj_modrm_m(1, 7, 216);
    let i = 0;
    while i < 16 fuel 16 {
        // mov rax, [rdi + child word]; test rax, rax; jz empty
        xj_asm_m64(XJ_MOV + 2, 0, 7, 88 + (i << 3));
        xj_asm_test64(0, 0);
        let jz = xjk_fwd(0x84);
        // cmp byte [rcx], 33; jnz fail
        xj_b(0x80); xj_modrm_m(7, 1, 0); xj_b(33);
        r3_bmjf[i] = xjk_fwd(0x85);
        let k = 0;
        while k < 5 fuel 5 {
            let o = k << 3;
            if k == 4 {
                o = 25;
                if r3_canary == 15 {
                    o = 24;
                }
            }
            xj_asm_m64(XJ_MOV + 2, 0, 1, 1 + o);
            xj_asm_m64(XJ_MOV, 0, 2, o);
            k = k + 1;
        }
        xj_asm_addi64(2, 33);
        xj_asm_addi64(1, 34);
        let jn = xjk_fwd5(0xe9);
        xjk_land(jz);
        // mov byte [rdx], 0x80; add rdx, 1
        xj_b(0xc6); xj_modrm_m(0, 2, 0); xj_b(0x80);
        xj_asm_addi64(2, 1);
        xjk_land5(jn);
        i = i + 1;
    }
    xj_b(0xc6); xj_modrm_m(0, 2, 0); xj_b(0x80);
    xj_asm_addi64(2, 1);
    // rax = payload length = rdx - rsi - 8
    xj_asm_rr64(XJ_MOV, 0, 2);
    xj_asm_rr64(XJ_SUB, 0, 6);
    xj_asm_subi64(0, 8);
    // under 56: a short list, left to the loop
    xj_asm_cmpi64(0, 56);
    r3_bmjf[16] = xjk_fwd(0x82);
    let lim = 256;
    if r3_canary == 16 {
        lim = 274;
    }
    xj_asm_cmpi64(0, lim);
    let jb = xjk_fwd(0x82);
    // f9 len16 at w + 5
    xj_b(0xc6); xj_modrm_m(0, 6, 5); xj_b(0xf9);
    xj_b(0x88); xj_modrm_m(0, 6, 7);
    xj_asm_rr64(XJ_MOV, 1, 0);
    xj_asm_sh64(XJ_SHR, 1, 8);
    xj_b(0x88); xj_modrm_m(1, 6, 6);
    xj_asm_addi64(0, 3);
    xj_asm_sh64(XJ_SHL, 0, 16);
    xj_asm_ori64(0, 5);
    let je = xjk_fwd5(0xe9);
    // f8 len at w + 6
    xjk_land(jb);
    xj_b(0xc6); xj_modrm_m(0, 6, 6); xj_b(0xf8);
    xj_b(0x88); xj_modrm_m(0, 6, 7);
    xj_asm_addi64(0, 2);
    xj_asm_sh64(XJ_SHL, 0, 16);
    xj_asm_ori64(0, 6);
    xjk_land5(je);
    return 0;
}

// ---- a batch of branches' messages as generated code ----
//
// r3_bbj(): r3_bown's loop over sorted branch jobs [r3_bcb[0], r3_bcb[1])
// as generated code, so a branch costs one pass through it rather than a
// call into r3_bmj with its frame and span checks: for each job (its node
// r3_bsn[j]; an eref-only one, bit 8 of r3_bsd[j], skipped) the node six
// jobs ahead prefetched, r3_bmj's body into message slot r3_bcb[2], the
// batch arrays of that slot set as r3_q sets them (r3_mid, r3_mpar 0,
// r3_mof, r3_mlen, r3_msrc, r3_mdst), the node's dirty bit cleared. It
// returns 0 at the range's end, 2 when the batch is full (r3_qrun first),
// 1 at a job it declines (a node id at or past R3_PU - 16, or what r3_bmj
// declines: r3_branch_loop encodes that one), with r3_bcb[0] and [2] the
// next job and slot. Registers: r8 r3_bcb, r9 j, r10 the range's end, r11
// the slot, rdi the node, rsi the slot's address, rax rcx rdx scratch
// (call2 saves every register tl0c holds).
var r3_bbj: u64;          // its entry (0: not built; r3_bown's own loop then)
var r3_bcb: [u64; 4];     // next job | end | next message slot

// movabs r, v
fn r3_jmovi(r: u64, v: u64) -> u64 {
    xj_b(0x48 | ((r >> 3) & 1));
    xj_b(0xb8 + (r & 7));
    xj_d32(v & 4294967295);
    return xj_d32(v >> 32);
}

// [r3_bcb] = r9, [r3_bcb + 16] = r11; eax = v; ret
fn r3_bbj_exit(v: u64) -> u64 {
    xj_asm_m64(XJ_MOV, 9, 8, 0);
    xj_asm_m64(XJ_MOV, 11, 8, 16);
    xj_b(0xb8); xj_d32(v);
    return xj_asm_ret();
}

// rcx = table t + r11 * 8 (the slot's word in a batch array)
fn r3_bbj_slot(t: u64) -> u64 {
    r3_jmovi(1, t);
    xj_asm_rr64(XJ_MOV, 0, 11);
    xj_asm_sh64(XJ_SHL, 0, 3);
    return xj_asm_rr64(XJ_ADD, 1, 0);
}

fn r3_bbj_build() -> u64 {
    let f = xj_begin();
    r3_jmovi(8, r3_ident(r3_bcb));
    xj_asm_m64(XJ_MOV + 2, 9, 8, 0);
    xj_asm_m64(XJ_MOV + 2, 10, 8, 8);
    xj_asm_m64(XJ_MOV + 2, 11, 8, 16);
    let top = xj_pos;
    // j >= end: done
    xj_asm_rr64(0x39, 9, 10);
    let jdone = xjk_fwd(0x83);
    // prefetch job j + 6's node
    xj_asm_rr64(XJ_MOV, 0, 9);
    xj_asm_addi64(0, 6);
    xj_asm_rr64(0x39, 0, 10);
    let jnp = xjk_fwd(0x83);
    xj_asm_sh64(XJ_SHL, 0, 3);
    r3_jmovi(1, r3_ident(r3_bsn));
    xj_asm_rr64(XJ_ADD, 0, 1);
    xj_asm_m64(XJ_MOV + 2, 0, 0, 0);
    xj_alui64(4, 0, 134217727);
    xj_asm_sh64(XJ_SHL, 0, 7);
    r3_jmovi(1, r3_pool());
    xj_asm_rr64(XJ_ADD, 0, 1);
    // its first six lines: a branch of 3 units whole, a larger one's
    // header, children and first references (the references packed, so a
    // small branch's last lines are another node's)
    let pfo = 0;
    while pfo < 6 fuel 6 {
        xj_b(0x0f); xj_b(0x18); xj_modrm_m(1, 0, pfo << 6);
        pfo = pfo + 1;
    }
    xjk_land(jnp);
    // rdx = r3_bsd[j], rdi = r3_bsn[j]
    xj_asm_rr64(XJ_MOV, 0, 9);
    xj_asm_sh64(XJ_SHL, 0, 3);
    r3_jmovi(1, r3_ident(r3_bsd));
    xj_asm_rr64(XJ_ADD, 1, 0);
    xj_asm_m64(XJ_MOV + 2, 2, 1, 0);
    r3_jmovi(1, r3_ident(r3_bsn));
    xj_asm_rr64(XJ_ADD, 1, 0);
    xj_asm_m64(XJ_MOV + 2, 7, 1, 0);
    // eref only: skip
    xj_b(0x48); xj_b(0xf7); xj_b(0xc2); xj_d32(256);
    let jsk = xjk_fwd(0x85);
    xj_asm_cmpi64(7, R3_PU - 16);
    let jst = xjk_fwd(0x83);
    // r3_mid[slot] = id
    r3_bbj_slot(r3_ident(r3_mid));
    xj_asm_m64(XJ_MOV, 7, 1, 0);
    // rdi = the node, rsi = the slot's message
    xj_asm_sh64(XJ_SHL, 7, 7);
    r3_jmovi(1, r3_pool());
    xj_asm_rr64(XJ_ADD, 7, 1);
    xj_asm_rr64(XJ_MOV, 6, 11);
    xj_asm_rr64(XJ_MOV, 0, 11);
    xj_asm_sh64(XJ_SHL, 6, 9);
    xj_asm_sh64(XJ_SHL, 0, 7);
    xj_asm_rr64(XJ_ADD, 6, 0);
    r3_jmovi(0, bufaddr(r3_mb));
    xj_asm_rr64(XJ_ADD, 6, 0);
    r3_bmj_body();
    // rdx = len, rax = offset in the slot; rsi = slot * 640 + offset
    xj_asm_rr64(XJ_MOV, 2, 0);
    xj_asm_sh64(XJ_SHR, 2, 16);
    xj_alui64(4, 0, 7);
    xj_asm_rr64(XJ_MOV, 6, 11);
    xj_asm_sh64(XJ_SHL, 6, 9);
    xj_asm_rr64(XJ_ADD, 6, 0);
    xj_asm_rr64(XJ_MOV, 0, 11);
    xj_asm_sh64(XJ_SHL, 0, 7);
    xj_asm_rr64(XJ_ADD, 6, 0);
    // r3_mlen, r3_mof, r3_msrc, r3_mpar, r3_mdst of the slot
    r3_bbj_slot(r3_ident(r3_mlen));
    xj_asm_m64(XJ_MOV, 2, 1, 0);
    r3_bbj_slot(r3_ident(r3_mof));
    xj_asm_m64(XJ_MOV, 6, 1, 0);
    r3_bbj_slot(r3_ident(r3_msrc));
    r3_jmovi(2, bufaddr(r3_mb));
    xj_asm_rr64(XJ_ADD, 2, 6);
    xj_asm_m64(XJ_MOV, 2, 1, 0);
    r3_bbj_slot(r3_ident(r3_mpar));
    xj_asm_rr32(XJ_XOR, 2, 2);
    xj_asm_m64(XJ_MOV, 2, 1, 0);
    r3_bbj_slot(r3_ident(r3_mdst));
    xj_asm_rr64(XJ_MOV, 2, 11);
    xj_asm_sh64(XJ_SHL, 2, 5);
    r3_jmovi(0, bufaddr(r3_mdg));
    xj_asm_rr64(XJ_ADD, 2, 0);
    xj_asm_m64(XJ_MOV, 2, 1, 0);
    // the node clean: and qword [rdi], ~256 (canary 19 leaves it dirty)
    if r3_canary != 19 {
        xj_b(0x48); xj_b(0x81); xj_modrm_m(4, 7, 0); xj_d32(4294967039);
    }
    // next slot and job; a full batch goes back to r3_qrun
    xj_asm_addi64(11, 1);
    xj_asm_addi64(9, 1);
    xj_asm_cmpi64(11, R3_MN);
    let jfull = xjk_fwd(0x83);
    xj_asm_jmp32(top);
    xjk_land(jsk);
    xj_asm_addi64(9, 1);
    xj_asm_jmp32(top);
    xjk_land(jdone);
    r3_bbj_exit(0);
    xjk_land(jfull);
    r3_bbj_exit(2);
    // declined: job j to the loop
    let i = 0;
    while i < 17 fuel 17 {
        xjk_land(r3_bmjf[i]);
        i = i + 1;
    }
    xjk_land(jst);
    r3_bbj_exit(1);
    xj_end();
    return f;
}

@trusted("calls r3_bmj, generated once by r3_bmj_build in the process that starts r3 and never rewritten, only when it is not 0: it reads only xn[0, 768) and writes only w[5, 537), and returns 0 or len << 16 plus 5 or 6, the message being len bytes from w + 5 or w + 6") @span(xn, 768, w, 640) fn r3_bmj_call(xn: u64, w: u64) -> u64 {
    return rt_call2(r3_bmj, xn, w);
}

@trusted("calls f, r3_bbj (from r3_bown_j), generated once by its builder in the process that starts r3 and never rewritten, only when it is not 0, with r3_bcb[0] <= r3_bcb[1] <= R3_JCAP and r3_bcb[2] < R3_MN: r3_bbj reads r3_bsn and r3_bsd at jobs below r3_bcb[1] and the 768 bytes of each node id below R3_PU - 16 they name, writes r3_bmj's bytes of message slots below R3_MN in r3_mb, those slots' words of r3_mid, r3_mpar, r3_mof, r3_mlen, r3_msrc and r3_mdst, the dirty bit of each node it encodes and r3_bcb[0] and [2], and returns 0, 1 or 2") fn r3_jbatch(f: u64) -> u64 {
    return rt_call2(f, 0, 0);
}

// branch id's own node: its children's references (held in it) and the
// empty value; the generated encoder when it applies, else the loop
@span(buf, cap) fn r3_branch_msg(buf: u64, cap: u64, base: u64, id: u64) -> u64 {
    if r3_bmj != 0 {
        let rv = r3_bmj_call(r3_nd(id), mpt_sl(buf, cap, base, 640));
        if rv != 0 {
            r3_ml1 = rv >> 16;
            return base + (rv & 7);
        }
    }
    return r3_branch_loop(buf, cap, base, id);
}

// The same message, a child at a time (any references).
@span(buf, cap) fn r3_branch_loop(buf: u64, cap: u64, base: u64, id: u64) -> u64 {
    let w = mpt_sl(buf, cap, base, 640);
    let xn = r3_nd(id);
    let o = 8;
    let i = 0;
    let sl = 0;
    while i < 16 && o < 560 fuel 16 {
        let c = load64(xn + 88 + (i << 3));
        if c == 0 {
            store8(w + o, 0x80);
            o = o + 1;
        } else {
            // the references are packed: the next slot
            let src = xn + 216 + 34 * (sl & 15);
            sl = wadd(sl, 1);
            let l = load8(src);
            if l == 0 || l > 33 {
                return r3_halt(R3_HALT + 35);
            }
            r3_cp33(w + o, src + 1);
            o = o + l;
        }
        i = i + 1;
    }
    if o >= 600 {
        return r3_halt(R3_HALT + 35);
    }
    store8(w + o, 0x80);
    o = o + 1;
    let pl = o - 8;
    let p0 = base + 8;
    let s = r3_wrap(buf, cap, p0, pl);
    r3_ml1 = wadd(pl, wsub(p0, s));
    return s;
}

// the extension at depth d over nibbles [d, b) to branch id
@span(buf, cap) fn r3_ext_msg(buf: u64, cap: u64, base: u64, id: u64, d: u64) -> u64 {
    let p0 = wadd(base, 8);
    let b = r3_b(id);
    let h = r3_hp(buf, cap, p0, id, d, b, 0);
    let r = r3_putref(buf, cap, wadd(p0, h), id);
    let pl = h + r;
    let s = r3_wrap(buf, cap, p0, pl);
    r3_ml1 = wadd(pl, wsub(p0, s));
    return s;
}

// Queue message (first byte s, length r3_ml1) of node id for the batch,
// its reference for par (its parent link, r3_par; or the node's own bref
// when the batch runs with sel 0); a message under 32 bytes is its own
// reference (no hash).
@halts("unreviewed") fn r3_q(id: u64, s: u64, par: u64) -> u64 {
    if r3_mn >= R3_MN {
        return r3_halt(R3_HALT + 38);
    }
    let j = r3_mn;
    r3_mid[j] = id;
    r3_mpar[j] = par;
    r3_mof[j] = s;
    r3_mlen[j] = r3_ml1;
    r3_msrc[j] = wadd(bufaddr(r3_mb), s);
    r3_mdst[j] = wadd(bufaddr(r3_mdg), (j << 5));
    r3_mn = j + 1;
    if r3_ml1 < 32 {
        r3_mshort = wadd(r3_mshort, 1);
    }
    return 0;
}

var r3_mshort: u64;       // messages of the batch under 32 bytes (their own references)

var r3_mpar: [u64; 4096];

// Hash the batch and store each reference: sel 0 a branch's own bref (byte
// 40), sel 1 the reference its parent holds.
@total fn r3_qrun(sel: u64) -> u64 {
    let n = r3_mn;
    if n == 0 {
        return 0;
    }
    let j = 0;
    if r3_mshort == 0 {
        // every message is hashed (the usual batch): its own arrays
        keccak256_many(n, r3_msrc, r3_mlen, r3_mdst);
        r3_nhash = wadd(r3_nhash, n);
    } else {
        let h = 0;
        while j < n && j < R3_MN fuel 4096 {
            if r3_mlen[j] >= 32 && h < R3_MN {
                r3_hsrc[h] = r3_msrc[j];
                r3_hlen[h] = r3_mlen[j];
                r3_hdst[h] = r3_mdst[j];
                h = h + 1;
            }
            j = j + 1;
        }
        if h > 0 {
            keccak256_many(h, r3_hsrc, r3_hlen, r3_hdst);
            r3_nhash = wadd(r3_nhash, h);
        }
    }
    r3_mshort = 0;
    j = 0;
    while j < n && j < R3_MN fuel 4096 {
        let id = r3_mid[j];
        let l = r3_mlen[j];
        if sel == 0 {
            if l >= 32 {
                let dg = mpt_sl(bufaddr(r3_mdg), 131072, (j << 5), 32);
                let x0 = load64(dg);
                let x1 = load64(dg + 8);
                let x2 = load64(dg + 16);
                let x3 = load64(dg + 24);
                let nn = r3_nd(id);
                store64(nn + 40, 0xa0 | (x0 << 8));
                store64(nn + 48, (x0 >> 56) | (x1 << 8));
                store64(nn + 56, (x1 >> 56) | (x2 << 8));
                store64(nn + 64, (x2 >> 56) | (x3 << 8));
                store64(nn + 72, x3 >> 56);
                store64(nn, (load64(nn) & not(255 << 32)) | (33 << 32));
            } else {
                rlp_copy_from(r3_pool(), R3_PB, r3_bo(id, 40), bufaddr(r3_mb), R3_MBB, r3_mof[j], l);
                r3_hset(id, 32, 255, l);
            }
        } else {
            let par = r3_mpar[j];
            let at = r3_crs(par);
            if l >= 32 {
                let dst = mpt_sl(r3_pool(), R3_PB, at, 40);
                let dg = mpt_sl(bufaddr(r3_mdg), 131072, (j << 5), 32);
                store8(dst, 33);
                store8(dst + 1, 0xa0);
                store64(dst + 2, load64(dg));
                store64(dst + 10, load64(dg + 8));
                store64(dst + 18, load64(dg + 16));
                store64(dst + 26, load64(dg + 24));
            } else {
                pf_w8(r3_pool(), R3_PB, at, l);
                rlp_copy_from(r3_pool(), R3_PB, at + 1, bufaddr(r3_mb), R3_MBB, r3_mof[j], l);
            }
        }
        j = j + 1;
    }
    r3_mn = 0;
    return 0;
}

// The flush's jobs: dirty leaves and branches (node, depth (| eref-only
// << 8 for branches), parent link r3_par), the branches bucketed by b,
// deepest first.
const R3_JCAP = 4194304;
var r3_ljn: [u64; 4194304];
var r3_ljd: [u64; 4194304];
var r3_ljp: [u64; 4194304];
@range(4194304) var r3_nl: u64;
var r3_bjn: [u64; 4194304];
var r3_bjd: [u64; 4194304];
var r3_bjp: [u64; 4194304];
@range(4194304) var r3_nbj: u64;
var r3_bsn: [u64; 4194304];
var r3_bsd: [u64; 4194304];
var r3_bsp: [u64; 4194304];
var r3_bc: [u64; 66];
var r3_stp: [u64; 4194304];

@halts("unreviewed") fn r3_jleaf(id: u64, d: u64, par: u64) -> u64 {
    if r3_nl >= R3_JCAP {
        r3_err = R3Err.Jobs;
        return r3_halt(R3_HALT + R3Err.Jobs);
    }
    r3_ljn[r3_nl] = id;
    r3_ljd[r3_nl] = d;
    r3_ljp[r3_nl] = par;
    r3_nl = r3_nl + 1;
    return 0;
}

@halts("unreviewed") fn r3_jbranch(id: u64, d: u64, eonly: u64, par: u64) -> u64 {
    if r3_nbj >= R3_JCAP {
        r3_err = R3Err.Jobs;
        return r3_halt(R3_HALT + R3Err.Jobs);
    }
    r3_bjn[r3_nbj] = id;
    r3_bjd[r3_nbj] = d | (eonly << 8);   // d carries b << 16
    r3_bjp[r3_nbj] = par;
    r3_nbj = r3_nbj + 1;
    return 0;
}

// A collected node's parent link par: parent << 9 | 256 (the parent's
// references are packed for it: the collect queues a branch's children
// right after its repack, and nothing changes the children before the
// pass ends) | its reference slot << 4 | its nibble. The slot comes from
// the parent's header while the collect has it in cache, so storing a
// reference reads only the slot's line, as with unpacked references.
@total fn r3_par(p: u64, s: u64, i: u64) -> u64 {
    return (p << 9) | 256 | ((s & 15) << 4) | (i & 15);
}

// The pool byte of the reference slot of par.
@halts("unreviewed") fn r3_crs(par: u64) -> u64 {
    let p = par >> 9;
    if p >= R3_PU - 16 || ((par >> 8) & 1) == 0 {
        return r3_halt(R3_HALT + 57);
    }
    let s = (par >> 4) & 15;
    return (p << 7) + R3_B_REFS + ((s << 5) + (s << 1));
}

// The length byte of the reference par's parent holds for it (0: none
// yet). (No calls: the collect runs it for most nodes it visits.)
@halts("unreviewed") fn r3_pref(par: u64) -> u64 {
    let p = par >> 9;
    if p >= R3_PU - 16 {
        return r3_halt(R3_HALT);
    }
    if ((par >> 8) & 1) == 0 {
        return 0;
    }
    let o = 216 + 34 * ((par >> 4) & 15);
    return (r3_pw[(p << 4) + (o >> 3)] >> ((o & 7) << 3)) & 255;
}

// The collect queue (breadth first, so the lines of the nodes queued are
// prefetched long before they are read).
const R3_QPF = 16;
@range(4194304) var r3_qh: u64;
@range(4194304) var r3_qt: u64;

// Node id's first four lines: the header, the key, the mask and the 16
// child words (bytes 88..215) a walk reads.
@total fn r3_pf(id: u64) -> u64 {
    let a = wadd(r3_pool(), 128 * (id & 134217727));
    prefetch(a);
    prefetch(wadd(a, 64));
    prefetch(wadd(a, 128));
    prefetch(wadd(a, 192));
    return 0;
}

@halts("unreviewed") fn r3_qpush(x: u64, d: u64, par: u64) -> u64 {
    let q = r3_qt;
    if q >= R3_SCAP - 1 {
        r3_err = R3Err.Jobs;
        return r3_halt(R3_HALT + R3Err.Jobs);
    }
    r3_stn[q] = x;
    r3_std[q] = d;
    r3_stp[q] = par;
    r3_qt = q + 1;
    return 0;
}

// Queue slot n of root block rb for the collect.
@total fn r3_collect(rb: u64, n: u64) -> u64 {
    let c = r3_child(rb, n);
    if c == 0 || rb >= R3_PU || n >= 16 {
        return 0;
    }
    return r3_qpush(c, 1 | 256, r3_par(rb, n, n));
}

// Collect the dirty nodes under the queued slots: a node is redone when it
// changed, sits at another depth than its reference was made at, or its
// parent holds no reference to it yet.
@halts("unreviewed") fn r3_collect_run() -> u64 {
    let it = 0;
    while r3_qh < r3_qt && it < 4194304 fuel 4194304 {
        it = it + 1;
        let qi = r3_qh;
        r3_qh = qi + 1;
        // the node R3_QPF entries ahead (its header, mask and children lines)
        if qi + R3_QPF < r3_qt && qi + R3_QPF < R3_SCAP {
            let a = wadd(r3_pool(), 128 * (r3_stn[qi + R3_QPF] & 134217727));
            prefetch(a);
            prefetch(wadd(a, 64));
            prefetch(wadd(a, 128));
            prefetch(wadd(a, 192));
        }
        let x = r3_stn[qi];
        let dq = r3_std[qi];
        let d = dq & 255;
        // bit 8: the parent is a root block or a branch deferred to the close
        let pdef = (dq >> 8) & 1;
        r3_nvisit = wadd(r3_nvisit, 1);
        let par = r3_stp[qi];
        let xn = r3_nd(x);
        let hd = load64(xn);
        let k = R3Kind(hd & 255);
        let rdep = (hd >> 16) & 255;
        let bx = (hd >> 24) & 255;
        let dirty = (hd >> 8) & 1;
        // in a hash-ahead pass, a node that is done in this pass (anything
        // but a deferred branch) need not be descended into again: its bit
        // leaves its deferred parent's (or root block's) mask
        if r3_inahead == 1 && pdef == 1 && (k != R3Kind.Branch || bx >= r3_ahk) {
            let pn = r3_nd(par >> 9);
            store64(pn + 80, load64(pn + 80) & not(1 << (par & 15)));
        }
        // a clean node at the depth its reference was made at is redone only
        // when its parent holds no reference to it (read only then)
        if k == R3Kind.Leaf || k == R3Kind.Long {
            let skip = 0;
            if r3_inahead == 1 && dirty == 1 && rdep == d && r3_hot(hd) == 1 && r3_nohot == 0 && r3_hlfull == 0 {
                // hot, so listed: the close walks its key and hashes it
                // there, and this pass leaves it (its bit goes with the
                // parent's mask), when its parent already holds a
                // reference for it (a branch encodes from its children's)
                if r3_pref(par) != 0 {
                    skip = 1;
                }
            }
            if skip == 1 {
                r3_nhot = wadd(r3_nhot, 1);
            } else if dirty == 1 || rdep != d {
                r3_jleaf(x, d, par);
            } else if r3_pref(par) == 0 {
                r3_jleaf(x, d, par);
            }
        } else if k == R3Kind.Stub {
            if rdep != d {
                r3_jbranch(x, d | (bx << 16), 1, par);
            } else if r3_pref(par) == 0 {
                r3_jbranch(x, d | (bx << 16), 1, par);
            }
        } else if k == R3Kind.Lazy {
            // its reference is in its parent from the reveal on
            if r3_pref(par) == 0 {
                return r3_halt(R3_HALT + 56);
            }
        } else if k == R3Kind.Branch {
            // its references packed for the children it holds now, before
            // they or it are hashed (their references go into its slots)
            if (hd & R3_H_RP) != 0 {
                r3_repack(x);
            }
            let m = load64(xn + 80);
            // a hash-ahead pass leaves the branches above depth r3_ahk
            // dirty (their masks kept) for the close: every pass would
            // rehash them, and the close's pass does them once
            let defer = 0;
            if r3_inahead == 1 && bx < r3_ahk {
                defer = 1;
            }
            if defer == 1 {
                r3_ndefer = wadd(r3_ndefer, 1);
            } else if dirty == 1 || m != 0 {
                r3_jbranch(x, d | (bx << 16), 0, par);
            } else if rdep != d {
                r3_jbranch(x, d | (bx << 16), 1, par);
            } else if r3_pref(par) == 0 {
                r3_jbranch(x, d | (bx << 16), 1, par);
            }
            let i = 0;
            let mm = m & 65535;
            // the slots: the children packed below i (repacked above)
            let po = load64(xn) >> 48;
            let sc = 0;
            while i < 16 && mm != 0 fuel 16 {
                if (mm & 1) == 1 {
                    let ch = load64(xn + 88 + (i << 3));
                    if ch != 0 && bx < 64 && x < R3_PU {
                        r3_qpush(ch, (bx + 1) | (defer << 8), r3_par(x, sc, i));
                    }
                }
                sc = wadd(sc, (po >> i) & 1);
                mm = mm >> 1;
                i = i + 1;
            }
            if defer == 0 {
                store64(xn + 80, 0);
            }
        } else {
            return r3_halt(R3_HALT + 39);
        }
    }
    r3_qh = 0;
    r3_qt = 0;
    return 0;
}

// The own nodes of sorted branch jobs [c0, c1) (at most R3_MN), hashed.
@total fn r3_bown(c0: u64, c1: u64) -> u64 {
    if r3_bbj != 0 && c0 <= c1 && c1 <= R3_JCAP {
        return r3_bown_j(c0, c1);
    }
    let j = c0;
    let k = 0;
    while j < c1 && j < R3_JCAP && k < R3_MN fuel 4096 {
        k = k + 1;
        if j + 6 < c1 && j + 6 < R3_JCAP {
            let pa = wadd(r3_pool(), 128 * (r3_bsn[j + 6] & 134217727));
            prefetch(pa);
            prefetch(wadd(pa, 64));
            prefetch(wadd(pa, 128));
            prefetch(wadd(pa, 192));
            prefetch(wadd(pa, 256));
            prefetch(wadd(pa, 320));
        }
        let id2 = r3_bsn[j];
        if ((r3_bsd[j] >> 8) & 1) == 0 {
            let s2 = r3_branch_msg(bufaddr(r3_mb), R3_MBB, R3_MS * r3_mn, id2);
            r3_q(id2, s2, 0);
            let hn2 = r3_nd(id2);
            store64(hn2, load64(hn2) & not(256));
            if r3_mn == R3_MN {
                r3_qrun(0);
            }
        }
        j = j + 1;
    }
    r3_qrun(0);
    return 0;
}

// r3_bown through the generated batch loop (r3_bbj): the jobs it declines
// encoded by r3_branch_loop, a full batch hashed, then the rest.
@halts("unreviewed") fn r3_bown_j(c0: u64, c1: u64) -> u64 {
    r3_bcb[0] = c0;
    r3_bcb[1] = c1;
    r3_bcb[2] = r3_mn;
    let it = 0;
    while it < 8192 fuel 8192 {
        it = it + 1;
        let rv = r3_jbatch(r3_bbj);
        let m = r3_bcb[2];
        let j = r3_bcb[0];
        if m > R3_MN || j > c1 || j >= R3_JCAP {
            return r3_halt(R3_HALT + 41);
        }
        r3_mn = m;
        if rv == 0 {
            break;
        }
        if rv == 2 {
            r3_qrun(0);
        } else {
            let id2 = r3_bsn[j];
            let s2 = r3_branch_loop(bufaddr(r3_mb), R3_MBB, R3_MS * r3_mn, id2);
            r3_q(id2, s2, 0);
            let hn2 = r3_nd(id2);
            store64(hn2, load64(hn2) & not(256));
            if r3_mn == R3_MN {
                r3_qrun(0);
            }
            r3_bcb[0] = j + 1;
        }
        r3_bcb[2] = r3_mn;
    }
    r3_qrun(0);
    return 0;
}

// Their references at their depth, into their parents.
@halts("unreviewed") fn r3_beref(c0: u64, c1: u64) -> u64 {
    let j = c0;
    let k = 0;
    while j < c1 && j < R3_JCAP && k < R3_MN fuel 4096 {
        k = k + 1;
        let id3 = r3_bsn[j];
        let d3 = r3_bsd[j] & 255;
        let p3 = r3_bsp[j];
        let b3 = (r3_bsd[j] >> 16) & 255;
        let stale = 0;
        if r3_canary == 2 && ((r3_bsd[j] >> 8) & 1) == 1 {
            stale = 1;
        }
        if stale == 1 {
            r3_hset(id3, 16, 255, d3);
        } else if d3 >= b3 {
            // its own reference is the parent's: 33 bytes copied, the
            // length byte says how many count
            let sn = r3_nd(id3);
            let hd3 = load64(sn);
            let l = (hd3 >> 32) & 255;
            if l > 33 || l == 0 {
                return r3_halt(R3_HALT + 40);
            }
            let dst = mpt_sl(r3_pool(), R3_PB, r3_crs(p3), 40);
            store8(dst, l);
            r3_cp33(dst + 1, sn + 40);
            store64(sn, (hd3 & not(255 << 16)) | ((d3 & 255) << 16));
        } else {
            let s3 = r3_ext_msg(bufaddr(r3_mb), R3_MBB, R3_MS * r3_mn, id3, d3);
            r3_q(id3, s3, p3);
            r3_hset(id3, 16, 255, d3);
            if r3_mn == R3_MN {
                r3_qrun(1);
            }
        }
        j = j + 1;
    }
    r3_qrun(1);
    return 0;
}

// Hash every collected job: leaves, then branches by depth, deepest first.
@total fn r3_run_jobs() -> u64 {
    r3_npass = wadd(r3_npass, 1);
    r3_collect_run();
    r3_njobs = wadd(r3_njobs, wadd(r3_nl, r3_nbj));
    let i = 0;
    while i < r3_nl && i < R3_JCAP fuel 4194304 {
        if i + 8 < r3_nl && i + 8 < R3_JCAP {
            r3_pf(r3_ljn[i + 8]);
        }
        let id = r3_ljn[i];
        let d = r3_ljd[i];
        let s = r3_leaf_msg(bufaddr(r3_mb), R3_MBB, R3_MS * r3_mn, id, d);
        r3_q(id, s, r3_ljp[i]);
        // clean, its reference made at depth d
        let hn = r3_nd(id);
        store64(hn, (load64(hn) & not(255 << 16) & not(256)) | ((d & 255) << 16));
        if r3_mn == R3_MN {
            r3_qrun(1);
        }
        i = i + 1;
    }
    r3_qrun(1);
    r3_nl = 0;
    // branches: counting sort by b
    let b = 0;
    while b < 66 fuel 66 {
        r3_bc[b] = 0;
        b = b + 1;
    }
    i = 0;
    while i < r3_nbj && i < R3_JCAP fuel 4194304 {
        let bb = (r3_bjd[i] >> 16) & 255;
        if bb < 64 {
            r3_bc[bb + 1] = wadd(r3_bc[bb + 1], 1);
        }
        i = i + 1;
    }
    b = 1;
    while b < 66 fuel 66 {
        r3_bc[b] = wadd(r3_bc[b], r3_bc[b - 1]);
        b = b + 1;
    }
    i = 0;
    while i < r3_nbj && i < R3_JCAP fuel 4194304 {
        let bb2 = (r3_bjd[i] >> 16) & 255;
        if bb2 < 64 {
            let at = r3_bc[bb2];
            if at < R3_JCAP {
                r3_bsn[at] = r3_bjn[i];
                r3_bsd[at] = r3_bjd[i];
                r3_bsp[at] = r3_bjp[i];
            }
            r3_bc[bb2] = wadd(at, 1);
        }
        i = i + 1;
    }
    // after the scatter r3_bc[b] is the end of bucket b
    let lv = 64;
    while lv > 0 fuel 64 {
        lv = lv - 1;
        let lo = 0;
        if lv > 0 {
            lo = r3_bc[lv - 1];
        }
        let hi = r3_bc[lv];
        if hi > lo && hi <= R3_JCAP {
            // in chunks of R3_MN: the branches' own nodes, then their
            // references at their depth (an extension when d < b) into
            // their parents, while the chunk's lines are still in cache
            let c0 = lo;
            let it = 0;
            while c0 < hi && it < 4096 fuel 4096 {
                it = it + 1;
                let c1 = hi;
                if hi - c0 > R3_MN {
                    c1 = c0 + R3_MN;
                }
                r3_bown(c0, c1);
                r3_beref(c0, c1);
                c0 = c1;
            }
        }
    }
    r3_nbj = 0;
    return 0;
}

// Collect the dirty slots of root block rb (r3_run_jobs hashes them).
// (A hash-ahead pass keeps the root block's mask: the slots' top branches
// may be deferred to the close.)
@total fn r3_collect_rb(rb: u64) -> u64 {
    let m = r3_g(rb, R3_W_MASK);
    let n = 0;
    while n < 16 && m != 0 fuel 16 {
        if ((m >> n) & 1) == 1 {
            r3_collect(rb, n);
        }
        n = n + 1;
    }
    r3_s(rb, R3_W_XM, r3_g(rb, R3_W_XM) | m);
    if r3_inahead == 0 {
        r3_s(rb, R3_W_MASK, 0);
    }
    return 0;
}

var r3_inahead: u64;      // 1 during a hash-ahead pass
var r3_ahk: u64;          // its depth cutoff (r3_config_ahead; R3_AHK by default)
var r3_ndefer: u64;       // branches deferred to the close (counted)
var r3_nvisit: u64;       // nodes the collects visited
var r3_nohot: u64;        // 1: no hot-leaf deferral (r3_config_hot; tests compare)
var r3_njobs: u64;        // jobs collected before r3_collect_run (by r3_collect)
var r3_nrec: u64;         // ring records applied
var r3_npass: u64;        // collect passes
const R3_AHK = 4;          // dev Hand, 3M ring: 4 -> 17 ms close-to-root, 5 -> 37, 6 -> 109

// ---- summaries: a slot's reference at depth 1 and its root at depth 0 ----

// Slot n of rb (flushed) as an export record at buf[off .. off + R3_XE).
@span(buf, cap) fn r3_summary(buf: u64, cap: u64, off: Off, rb: u64, n: u64) -> u64 {
    if off > cap || cap - off < R3_XE {
        return r3_halt(R3_HALT + 41);
    }
    r3_kstore(rb, mpt_sl(buf, cap, off, 32));
    pf_w64(buf, cap, off + 32, n);
    let c = r3_child(rb, n);
    if c == 0 {
        pf_w64(buf, cap, off + 40, R3Sum.Empty);
        pf_w64(buf, cap, off + 48, 0);
        return 0;
    }
    let kind = R3Sum.Node;
    if r3_isleaf(c) == 1 {
        kind = R3Sum.Leaf;
    }
    pf_w64(buf, cap, off + 40, kind);
    let rl = r3_putcref(buf, cap, off + 56, rb, n);
    pf_w64(buf, cap, off + 48, rl);
    // the root at depth 0, were this slot the trie's only one
    let s = 0;
    if kind == R3Sum.Leaf {
        s = r3_leaf_msg(bufaddr(r3_one), 640, 0, c, 0);
    } else {
        s = r3_ext_msg(bufaddr(r3_one), 640, 0, c, 0);
    }
    let ml = r3_ml1;
    st_keccak256(mpt_sl(bufaddr(r3_one), 640, s, ml), ml, mpt_sl(buf, cap, off + 96, 32));
    r3_nhash = wadd(r3_nhash, 1);
    return 0;
}

// The root of 16 summaries (records of R3_XE bytes at buf[off ..], stride
// st) into out: empty, the only one's root at depth 0, or the branch of
// their depth-1 references.
@span(buf, cap, out, 32) fn r3_combine(buf: u64, cap: u64, off: Off, st: u64, out: u64) -> u64 {
    if st > 4096 || off > cap {
        return r3_halt(R3_HALT + 42);
    }
    let cnt = 0;
    let one = 0;
    let n = 0;
    while n < 16 fuel 16 {
        let r = wadd(off, st * n);
        if pf_r64(buf, cap, wadd(r, 40)) != R3Sum.Empty {
            cnt = wadd(cnt, 1);
            one = r;
        }
        n = n + 1;
    }
    if cnt == 0 {
        rlp_copy_from(out, 32, 0, bufaddr(r3_eroot), 32, 0, 32);
        return 0;
    }
    if cnt == 1 {
        rlp_copy_from(out, 32, 0, buf, cap, wadd(one, 96), 32);
        return 0;
    }
    let p0 = 8;
    let o = p0;
    n = 0;
    while n < 16 fuel 16 {
        let r2 = wadd(off, st * n);
        if o > 600 {
            return r3_halt(R3_HALT + 42);
        }
        if pf_r64(buf, cap, wadd(r2, 40)) == R3Sum.Empty {
            pf_w8(bufaddr(r3_one), 640, o, 0x80);
            o = o + 1;
        } else {
            let rl = pf_r64(buf, cap, wadd(r2, 48));
            if rl == 0 || rl > 33 {
                return r3_halt(R3_HALT + 42);
            }
            rlp_copy_from(bufaddr(r3_one), 640, o, buf, cap, wadd(r2, 56), rl);
            o = o + rl;
        }
        n = n + 1;
    }
    if o > 630 {
        return r3_halt(R3_HALT + 42);
    }
    pf_w8(bufaddr(r3_one), 640, o, 0x80);
    o = o + 1;
    let s = r3_wrap(bufaddr(r3_one), 640, p0, o - p0);
    let ml = wsub(o, s);
    st_keccak256(mpt_sl(bufaddr(r3_one), 640, s, ml), ml, out);
    r3_nhash = wadd(r3_nhash, 1);
    return 0;
}

// ---- the owner directory (per process) ----

const R3_DCAP = 2097152;
var r3_dir: [u64; 2097152];
@range(2097153) var r3_ndir: u64;

@total fn r3_dhash() -> u64 {
    let h = r3_ow[0] ^ rotl(r3_ow[1], 17) ^ rotl(r3_ow[2], 31) ^ rotl(r3_ow[3], 47);
    h = h ^ (h >> 29) ^ (h >> 41);
    return h & (R3_DCAP - 1);
}

@total fn r3_oeq(id: u64) -> u64 {
    if r3_g(id, 1) == r3_ow[0] && r3_g(id, 2) == r3_ow[1] && r3_g(id, 3) == r3_ow[2] && r3_g(id, 4) == r3_ow[3] {
        return 1;
    }
    return 0;
}

// The root block of owner r3_ow (made when absent).
// A direct-mapped cache of root blocks by their owner's first word (64
// lines): one compare a lookup for the few owners a block writes.
var r3_oc: [u64; 64];

@total fn r3_owner() -> u64 {
    let o0 = r3_ow[0];
    let li = o0 & 63;
    let a = r3_oc[li];
    if a != 0 && a < R3_PU - 16 {
        let on = r3_nd(a);
        if load64(on + 8) == o0 && load64(on + 16) == r3_ow[1] && load64(on + 24) == r3_ow[2] && load64(on + 32) == r3_ow[3] {
            return a;
        }
    }
    let rb0 = r3_owner_slow();
    r3_oc[li] = rb0;
    return rb0;
}

@halts("unreviewed") fn r3_owner_slow() -> u64 {
    let i = r3_dhash();
    let l = 0;
    while l < R3_DCAP && r3_dir[i] != 0 fuel 2097152 {
        if r3_oeq(r3_dir[i]) == 1 {
            return r3_dir[i];
        }
        i = (i + 1) & (R3_DCAP - 1);
        l = l + 1;
    }
    let nd = r3_ndir;
    if l == R3_DCAP || nd >= R3_DCAP / 2 {
        r3_err = R3Err.Dir;
        return r3_halt(R3_HALT + R3Err.Dir);
    }
    let rb = r3_new(R3Kind.Root);
    let j = 0;
    while j < 4 fuel 4 {
        r3_s(rb, 1 + j, r3_ow[j]);
        j = j + 1;
    }
    r3_hset(rb, 8, 1, 0);
    if r3_dir[i] == 0 {
        r3_dir[i] = rb;
    }
    r3_ndir = nd + 1;
    return rb;
}

// ---- the worker ----

@total fn r3_wof(n: u64) -> u64 {
    return ((n & 15) * r3_r) >> 4;
}

// This worker's nibbles, as a mask.
@total fn r3_mine() -> u64 {
    let m = 0;
    let n = 0;
    while n < 16 fuel 16 {
        if r3_wof(n) == r3_w {
            m = m | (1 << n);
        }
        n = n + 1;
    }
    return m;
}

// touched root blocks of this block (storage) and pending accounts
const R3_TCAP = 1048576;
var r3_tl: [u64; 1048576];
@range(1048577) var r3_ntl: u64;
var r3_al: [u64; 1048576];
@range(1048577) var r3_nal: u64;
var r3_blk: u64;          // the block being applied (its number + 1; 0 before the first close)
var r3_cur: R3Close;      // epoch of the block being applied (its close count + 1)

@insns(85)
@halts("unreviewed") fn r3_touch(rb: u64) -> u64 {
    if rb >= R3_PU - 16 {
        return r3_halt(R3_HALT);
    }
    if load64(r3_nd(rb) + 40) != r3_cur {
        if r3_ntl >= R3_TCAP {
            r3_err = R3Err.Export;
            return r3_halt(R3_HALT + R3Err.Export);
        }
        r3_s(rb, 5, r3_cur);
        r3_tl[r3_ntl] = rb;
        r3_ntl = r3_ntl + 1;
    }
    return 0;
}

@halts("unreviewed") fn r3_pend(rb: u64) -> u64 {
    if r3_g(rb, 6) != r3_cur {
        if r3_nal >= R3_TCAP {
            r3_err = R3Err.Export;
            return r3_halt(R3_HALT + R3Err.Export);
        }
        r3_s(rb, 6, r3_cur);
        r3_s(rb, 7, 0);
        r3_al[r3_nal] = rb;
        r3_nal = r3_nal + 1;
    }
    return 0;
}

// The RLP of the 32-byte big-endian value at p into r3_vb: its length (0:
// zero). The value's words are shifted left past its leading zero bytes
// and stored whole after the header byte (r3_vb's bytes past the length
// are scratch: a leaf copies and compares only its length).
@insns(240)
@span(p, 32) fn r3_uval(p: u64) -> u64 {
    let w0 = bswap(load64(p));
    let w1 = bswap(load64(p + 8));
    let w2 = bswap(load64(p + 16));
    let w3 = bswap(load64(p + 24));
    let lz = 32;
    if w0 != 0 {
        lz = r3_clzn(w0) >> 1;
    } else if w1 != 0 {
        lz = 8 + (r3_clzn(w1) >> 1);
    } else if w2 != 0 {
        lz = 16 + (r3_clzn(w2) >> 1);
    } else if w3 != 0 {
        lz = 24 + (r3_clzn(w3) >> 1);
    }
    if lz >= 32 {
        return 0;
    }
    let n = 32 - lz;
    if n == 1 && w3 < 0x80 {
        r3_vb[0] = w3;
        return 1;
    }
    // whole words first, then the bits left of the first nonzero byte
    let a0 = w0;
    let a1 = w1;
    let a2 = w2;
    let a3 = w3;
    let q = lz >> 3;
    if q == 1 {
        a0 = w1; a1 = w2; a2 = w3; a3 = 0;
    } else if q == 2 {
        a0 = w2; a1 = w3; a2 = 0; a3 = 0;
    } else if q == 3 {
        a0 = w3; a1 = 0; a2 = 0; a3 = 0;
    }
    let r = (lz & 7) << 3;
    if r != 0 {
        a0 = (a0 << r) | (a1 >> (64 - r));
        a1 = (a1 << r) | (a2 >> (64 - r));
        a2 = (a2 << r) | (a3 >> (64 - r));
        a3 = a3 << r;
    }
    let vb = mpt_sl(bufaddr(r3_vb), 256, 0, 40);
    store8(vb, 0x80 + n);
    store64(vb + 1, bswap(a0));
    store64(vb + 9, bswap(a1));
    store64(vb + 17, bswap(a2));
    store64(vb + 25, bswap(a3));
    return n + 1;
}

// A SLOT record in r3_rec: owner @16, slot @48, value @80.
@total fn r3_apply_slot() -> u64 {
    return r3_apply_slot_at(bufaddr(r3_rec));
}

// Any other record copied to r3_rec (an ACCT reads its ACCT2 beside it):
// its length.
@span(rp, 128) fn r3_rec_copy(rp: u64) -> u64 {
    return rlp_copy_from(bufaddr(r3_rec), 256, 0, rp, 128, 0, R3_RE);
}

// A SLOT record at rp (owner @16, slot @48, value @80): the ring's own bytes.
@span(rp, 128) fn r3_apply_slot_at(rp: u64) -> u64 {
    return r3_apply_slot_kv(mpt_sl(rp, 128, 16, 32), mpt_sl(rp, 128, 48, 32), mpt_sl(rp, 128, 80, 32));
}

// A storage write in place: the hashed owner and slot (32 bytes each) and
// the 32-byte big-endian value (zero deletes) where they lie, a SLOT
// record's bytes or a write-set entry and its key-table row (a WSR), so
// both go through one path (the dirty marks, the hash-ahead count r3_ops,
// the bucket notes and, at the close, the storage roots and R3Err.NoAcct).
@span(own, 32, slot, 32, val, 32) fn r3_apply_slot_kv(own: u64, slot: u64, val: u64) -> u64 {
    r3_kload(own, 1);
    r3_kload(slot, 0);
    let rb = r3_owner();
    r3_touch(rb);
    let vl = r3_uval(val);
    if vl == 0 {
        r3_del(rb);
    } else {
        r3_put(rb, vl);
    }
    return r3_bk_note(rb);
}

// A DEL record: owner @16 (every worker gets it).
@total fn r3_apply_del() -> u64 {
    r3_kload(mpt_sl(bufaddr(r3_rec), 256, 16, 32), 1);
    let rb = r3_owner();
    r3_touch(rb);
    let mine = r3_mine();
    let n = 0;
    while n < 16 fuel 16 {
        if ((mine >> n) & 1) == 1 {
            r3_free_tree(r3_child(rb, n));
            r3_setchild(rb, n, 0);
        }
        n = n + 1;
    }
    r3_s(rb, R3_W_LD, r3_g(rb, R3_W_LD) | mine);
    r3_s(rb, R3_W_MASK, r3_g(rb, R3_W_MASK) | mine);
    // v2 drops a wiped owner's trie: no more records for it (depth 0 until
    // r3 restarts)
    r3_s(rb, R3_W_BD, 1);
    if r3_wof(r3_ow[0] >> 60) == r3_w {
        r3_pend(rb);
        r3_s(rb, 7, (r3_g(rb, 7) | R3_A_WIPED) & not(R3_A_PUT));
        // the combine cache starts empty
        let cb = r3_cache(rb);
        let k = 0;
        while k < 16 fuel 16 {
            r3_s(cb, 10 * k, 0);
            k = k + 1;
        }
    }
    return 0;
}

// The combine cache of rb (16 entries of 10 words: kind | ref1 len << 8,
// ref1 5 words, root0 4 words), made empty when absent.
@total fn r3_cache(rb: u64) -> u64 {
    let cb = r3_g(rb, 8);
    if cb == 0 {
        if r3_frc != 0 && r3_frc < R3_PU - 16 {
            // one an eviction freed (r3_evict_rb), made empty
            cb = r3_frc;
            r3_frc = r3_g(cb, 1);
            let z = 0;
            while z < 160 fuel 160 {
                r3_s(cb, z, 0);
                z = z + 1;
            }
            r3_live = wadd(r3_live, 10);
        } else {
            cb = r3_alloc(10);
        }
        r3_s(rb, 8, cb);
        r3_s(rb, 7, r3_g(rb, 7) | 8);
    }
    return cb;
}

var r3_frc: u64;          // free combine caches (10 units), linked through w1

// ---- eviction (r3_evict) ----

const R3_EVCAP = 1048576;
const R3_EVMARK = 18446744073709551615;
var r3_evl: [u64; 1048576];   // the root blocks one eviction frees
var r3_nev: u64;              // storage tries this worker evicted
var r3_nevf: u64;             // evictions the provider refused

// An EVICT record at r3_rec (r3_evict): the provider's view moved first
// (refused: nothing is evicted), then every root block in the directory
// last touched (w5: its slots written here; w6: pended as the owner's
// account worker) at or before close e's epoch and at least k closes ago,
// freed whole (r3_evict_rb). Canary 24 ignores e (only k), so a trie
// touched after the view's close is freed and read back stale.
@halts("unreviewed") fn r3_apply_evict() -> u64 {
    let e = pf_r64(bufaddr(r3_rec), 256, 8);
    let nb = pf_r64(bufaddr(r3_rec), 256, 16);
    let k = pf_r64(bufaddr(r3_rec), 256, 24);
    let view = pf_r64(bufaddr(r3_rec), 256, 32);
    // the walkers started on records ahead hold nodes this may free
    let s = 0;
    while s < R3_LA fuel 16 {
        r3_wkn[s] = 0;
        s = s + 1;
    }
    if r3p_advance(view) != 0 {
        r3_nevf = wadd(r3_nevf, 1);
        r3_shw(1024 * (r3_w & 15) + R3_C_EVF, r3_nevf);
        return 0;
    }
    // r3_cur is the epoch of close nb (the next): close e's is nb - e less
    if e >= nb || k > r3_cur || wsub(nb, e) > r3_cur {
        return 0;
    }
    let lim = wsub(r3_cur, wsub(nb, e));
    let lk = wsub(r3_cur, k);
    if lk < lim || r3_canary == 24 {
        lim = lk;
    }
    let n = 0;
    let j = 0;
    while j < R3_DCAP fuel 2097152 {
        let rb = r3_dir[j];
        if rb >= 16 && rb < R3_PU - 16 && n < R3_EVCAP {
            let t = r3_g(rb, 5);
            if r3_g(rb, 6) > t {
                t = r3_g(rb, 6);
            }
            if t <= lim {
                r3_evl[n] = rb;
                n = n + 1;
            }
        }
        j = j + 1;
    }
    if n == 0 {
        return 0;
    }
    // marked, so one pass over the bucket map finds their cells
    let m = 0;
    while m < n && m < R3_EVCAP fuel 1048576 {
        r3_s(r3_evl[m], 5, R3_EVMARK);
        m = m + 1;
    }
    // their bucket-map cells deleted (a cell an entry shifts into is read
    // again; a second pass catches entries that wrapped past the end)
    let pass = 0;
    while pass < 2 && r3_nbm > 0 fuel 2 {
        let i = 0;
        let it = 0;
        while i < R3_BMCAP && it < 4194304 fuel 4194304 {
            it = it + 1;
            let x = r3_bmrb[i];
            if x > 2 && x < R3_PU - 15 && r3_g(x - 1, 5) == R3_EVMARK {
                r3_bm_del(i);
            } else {
                i = i + 1;
            }
        }
        pass = pass + 1;
    }
    m = 0;
    while m < n && m < R3_EVCAP fuel 1048576 {
        r3_evict_rb(r3_evl[m]);
        m = m + 1;
    }
    r3_nev = wadd(r3_nev, n);
    r3_shw(1024 * (r3_w & 15) + R3_C_EVN, r3_nev);
    return 0;
}

// Bucket-map cell p deleted by a backward shift (every later entry of its
// probe run that may move into p does), so no lookup misses an entry.
@total fn r3_bm_del(p0: u64) -> u64 {
    let p = p0 & (R3_BMCAP - 1);
    let q = p;
    let it = 0;
    while it < R3_BMCAP fuel 1048576 {
        it = it + 1;
        q = (q + 1) & (R3_BMCAP - 1);
        let x = r3_bmrb[q];
        if x == 0 {
            break;
        }
        let h = r3_bm_h(x - 1, r3_bmb[q]);
        let mv = 0;
        if p <= q {
            if h <= p || h > q {
                mv = 1;
            }
        } else if h <= p && h > q {
            mv = 1;
        }
        if mv == 1 {
            r3_bmrb[p] = x;
            r3_bmb[p] = r3_bmb[q];
            r3_bmc[p] = r3_bmc[q];
            r3_bmep[p] = r3_bmep[q];
            p = q;
        }
    }
    r3_bmrb[p] = 0;
    r3_nbm = wsub(r3_nbm, 1);
    return 0;
}

// Root block rb freed whole: its slots' subtries, its combine cache and
// pending account node, its directory entry (a backward shift keeps every
// other owner's probe path) and its line in the lookup cache. 0, or 1 when
// it is not in the directory (then it is kept, nothing freed).
@halts("unreviewed") fn r3_evict_rb(rb: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        r3_ow[j] = r3_g(rb, 1 + j);
        j = j + 1;
    }
    if r3_oc[r3_ow[0] & 63] == rb {
        r3_oc[r3_ow[0] & 63] = 0;
    }
    let p = r3_dhash();
    let l = 0;
    while l < R3_DCAP && r3_dir[p] != rb fuel 2097152 {
        p = (p + 1) & (R3_DCAP - 1);
        l = l + 1;
    }
    if r3_dir[p] != rb {
        // not in the directory (cannot happen: it was found there): kept
        return 1;
    }
    let i = 0;
    while i < 16 fuel 16 {
        let ch = r3_child(rb, i);
        if ch == R3_LZ {
            r3_nlazy = wsub(r3_nlazy, 1);
        } else if ch != 0 {
            r3_free_tree(ch);
        }
        i = i + 1;
    }
    let cb = r3_g(rb, 8);
    if cb >= 16 && cb < R3_PU - 16 {
        r3_s(cb, 0, 0);
        r3_s(cb, 1, r3_frc);
        r3_frc = cb;
        r3_live = wsub(r3_live, 10);
    }
    let pb = r3_g(rb, 9);
    if pb >= 16 && pb < R3_PU - 16 {
        r3_s(pb, 0, 0);
        r3_s(pb, 1, r3_frl[1]);
        r3_frl[1] = pb;
        r3_live = wsub(r3_live, 1);
    }
    let q = p;
    let it = 0;
    while it < R3_DCAP fuel 2097152 {
        it = it + 1;
        q = (q + 1) & (R3_DCAP - 1);
        let x = r3_dir[q];
        if x == 0 {
            break;
        }
        let jj = 0;
        while jj < 4 fuel 4 {
            r3_ow[jj] = r3_g(x, 1 + jj);
            jj = jj + 1;
        }
        let h = r3_dhash();
        let mv = 0;
        if p <= q {
            if h <= p || h > q {
                mv = 1;
            }
        } else if h <= p && h > q {
            mv = 1;
        }
        if mv == 1 {
            r3_dir[p] = x;
            p = q;
        }
    }
    r3_dir[p] = 0;
    if r3_ndir > 0 {
        r3_ndir = r3_ndir - 1;
    }
    r3_free(rb);
    return 0;
}

// An ACCT record (nonce @8, addr @16, balance @48, codehash @80) and its
// ACCT2 (cc @16), at r3_rec[0..256).
@total fn r3_apply_acct() -> u64 {
    r3_kload(mpt_sl(bufaddr(r3_rec), 256, 16, 32), 1);
    let rb = r3_owner();
    r3_pend(rb);
    let pb = r3_g(rb, 9);
    if pb == 0 {
        pb = r3_alloc(1);
        r3_s(rb, 9, pb);
    }
    r3_s(pb, 0, pf_r64(bufaddr(r3_rec), 256, 8));
    rlp_copy_from(r3_pool(), R3_PB, r3_bo(pb, 8), bufaddr(r3_rec), 256, 48, 64);
    rlp_copy_from(r3_pool(), R3_PB, r3_bo(pb, 72), bufaddr(r3_rec), 256, 128 + 16, 32);
    r3_s(rb, 7, r3_g(rb, 7) | R3_A_PUT);
    return 0;
}

// The account leaf for rb into r3_vb: RLP[nonce, balance, sroot (32 bytes
// at r3_dg), codehash, cc ext]: its length.
@halts("unreviewed") fn r3_acct_enc(pb: u64) -> u64 {
    let pay = 8;
    let o = pay;
    let vb = bufaddr(r3_one);
    o = o + rlp_put_u64_s(vb, 640, o, r3_g(pb, 0));
    o = o + rlp_put_uint_be_s(vb, 640, o, mpt_sl(r3_pool(), R3_PB, r3_bo(pb, 8), 32), 32);
    pf_w8(vb, 640, o, 0xa0);
    rlp_copy_from(vb, 640, o + 1, bufaddr(r3_dg), 32, 0, 32);
    o = o + 33;
    pf_w8(vb, 640, o, 0xa0);
    rlp_copy_from(vb, 640, o + 1, r3_pool(), R3_PB, r3_bo(pb, 40), 32);
    o = o + 33;
    if pf_lz(mpt_sl(r3_pool(), R3_PB, r3_bo(pb, 72), 32)) < 32 {
        pf_w8(vb, 640, o, 0xa1);
        pf_w8(vb, 640, o + 1, 0);
        rlp_copy_from(vb, 640, o + 2, r3_pool(), R3_PB, r3_bo(pb, 72), 32);
        o = o + 34;
    }
    let s = r3_wrap(vb, 640, pay, o - pay);
    let n = wsub(o, s);
    if n > R3_VMAX {
        return r3_halt(R3_HALT + 43);
    }
    rlp_copy_from(bufaddr(r3_vb), 256, 0, vb, 640, s, n);
    return n;
}

// The offset of the storage root (32 bytes after 0xa0) in leaf id's
// account value, past the list header, the nonce and the balance.
@halts("unreviewed") fn r3_sroot_off(id: u64) -> Off {
    let vl = r3_vlen(id);
    let base = r3_bo(id, R3_B_VAL);
    if vl < 70 || vl > R3_VMAX {
        return r3_halt(R3_HALT + R3Err.NoAcct);
    }
    let o = 0;
    let h = pf_r8(r3_pool(), R3_PB, base);
    if h >= 0xf8 {
        o = 1 + (h - 0xf7);
    } else {
        o = 1;
    }
    let k = 0;
    while k < 2 fuel 2 {
        if o >= vl {
            return r3_halt(R3_HALT + R3Err.NoAcct);
        }
        let x = pf_r8(r3_pool(), R3_PB, base + o);
        if x < 0x80 {
            o = o + 1;
        } else if x <= 0xb7 {
            o = o + 1 + (x - 0x80);
        } else {
            return r3_halt(R3_HALT + R3Err.NoAcct);
        }
        k = k + 1;
    }
    if o + 33 > vl || pf_r8(r3_pool(), R3_PB, base + o) != 0xa0 {
        return r3_halt(R3_HALT + R3Err.NoAcct);
    }
    return o + 1;
}

// Load the combine cache of rb from the provider (the base state): each
// slot through a scratch root block, flushed, summarized.
var r3_xs: [u8; 2048];

@total fn r3_cache_load(rb: u64) -> u64 {
    let cb = r3_cache(rb);
    let t = r3_new(R3Kind.Root);
    r3_kcopy(t, rb);
    r3_hset(t, 8, 1, 0);
    let n = 0;
    while n < 16 fuel 16 {
        r3_load_slot(t, n);
        n = n + 1;
    }
    r3_collect_rb(t);
    r3_run_jobs();
    n = 0;
    while n < 16 fuel 16 {
        r3_summary(bufaddr(r3_xs), 2048, 0, t, n);
        r3_cache_put(cb, n, bufaddr(r3_xs), 2048, 0);
        r3_free_tree(r3_child(t, n));
        n = n + 1;
    }
    r3_free(t);
    return 0;
}

// Cache entry n of cb from the export record at buf[off ..].
@span(buf, cap) fn r3_cache_put(cb: u64, n: u64, buf: u64, cap: u64, off: Off) -> u64 {
    if n >= 16 {
        return 0;
    }
    let kind = pf_r64(buf, cap, off + 40);
    let rl = pf_r64(buf, cap, off + 48);
    if rl > 33 {
        return r3_halt(R3_HALT + 44);
    }
    r3_s(cb, 10 * n, kind | (rl << 8));
    rlp_copy_from(r3_pool(), R3_PB, r3_bo(cb, 80 * n + 8), buf, cap, off + 56, 40);
    rlp_copy_from(r3_pool(), R3_PB, r3_bo(cb, 80 * n + 48), buf, cap, off + 96, 32);
    return 0;
}

// The storage root of rb from its cache into r3_dg (through r3_xs's 16
// records).
@halts("unreviewed") fn r3_cache_root(rb: u64) -> u64 {
    let cb = r3_g(rb, 8);
    if cb == 0 {
        return r3_halt(R3_HALT + 45);
    }
    let n = 0;
    while n < 16 fuel 16 {
        let w = r3_g(cb, 10 * n);
        pf_w64(bufaddr(r3_xs), 2048, (n << 7) + 40, w & 255);
        pf_w64(bufaddr(r3_xs), 2048, (n << 7) + 48, (w >> 8) & 255);
        rlp_copy_from(bufaddr(r3_xs), 2048, (n << 7) + 56, r3_pool(), R3_PB, r3_bo(cb, 80 * n + 8), 40);
        rlp_copy_from(bufaddr(r3_xs), 2048, (n << 7) + 96, r3_pool(), R3_PB, r3_bo(cb, 80 * n + 48), 32);
        n = n + 1;
    }
    r3_combine(bufaddr(r3_xs), 2048, 0, 128, bufaddr(r3_dg));
    return 0;
}

// Shared export area of worker v, parity q.
@total fn r3_xoff(v: u64, q: u64) -> u64 {
    return R3_XOFF + (2 * (v & 15) + (q & 1)) * R3_XB;
}

// Phase 1 of a close: flush the touched slots, export their summaries.
@halts("unreviewed") fn r3_phase1(q: u64) -> u64 {
    r3_hot_mark_all();
    let i = 0;
    while i < r3_ntl && i < R3_TCAP fuel 1048576 {
        r3_collect_rb(r3_tl[i]);
        i = i + 1;
    }
    r3_run_jobs();
    r3_ops = 0;
    let xo = r3_xoff(r3_w, q);
    let cnt = 0;
    i = 0;
    while i < r3_ntl && i < R3_TCAP fuel 1048576 {
        let rb = r3_tl[i];
        let m = r3_g(rb, R3_W_XM);
        let n = 0;
        while n < 16 && m != 0 fuel 16 {
            if ((m >> n) & 1) == 1 {
                if cnt >= R3_XCAP {
                    r3_err = R3Err.Export;
                    return r3_halt(R3_HALT + R3Err.Export);
                }
                let skip = 0;
                if r3_canary == 3 && cnt == 0 {
                    skip = 1;
                }
                if skip == 0 {
                    r3_summary(r3_sh(), R3_SHB, xo + 64 + R3_XE * cnt, rb, n);
                    cnt = cnt + 1;
                }
            }
            n = n + 1;
        }
        r3_s(rb, R3_W_XM, 0);
        i = i + 1;
    }
    r3_shw(xo, cnt);
    r3_ntl = 0;
    // the storage tries' dirty buckets, as v2 records (after the hashing:
    // every reference fresh)
    r3_bk_export(q, 0);
    return 0;
}

// ---- storage roots out: every account a block's phase 2 wrote ----

const R3_SR_NONE = 18446744073709551615;

// Every storage-root area's header zeroed (a restart: no block's records).
@total fn r3_sroot_clear() -> u64 {
    let x = 0;
    while x < 32 fuel 32 {
        let so = R3_SOFF + x * R3_SRB;
        r3_shw(so, 0);
        r3_shw(so + 8, 0);
        r3_shw(so + 16, 0);
        x = x + 1;
    }
    return 0;
}

// Worker v's storage-root area for parity q.
@total fn r3_soff(v: u64, q: u64) -> u64 {
    return R3_SOFF + (2 * (v & 15) + (q & 1)) * R3_SRB;
}

var r3_blk_q: u64;        // the block whose close runs (for its exports' tag)

// One record: root block rb's owner, the 32-byte storage root at sr, exists.
@span(sr, 32) fn r3_sroot_out(so: u64, rb: u64, sr: u64, ex: u64) -> u64 {
    let n = r3_shr(so);
    if n >= R3_SRCAP {
        return r3_shw(so + 8, 1);
    }
    let rec = mpt_sl(r3_sh(), R3_SHB, wadd(so, 64 + R3_SRE * n), R3_SRE);
    r3_kstore(rb, rec);
    rlp_copy_from(rec, R3_SRE, 32, sr, 32, 0, 32);
    store64(rec + 64, ex);
    return r3_shw(so, n + 1);
}

// A record read of block bn's area (tag at off) is block bn's: its tag
// read before and after the copy (a seqlock: the writer of close bn + 2
// zeroes the tag before it rewrites a record, x86 keeps the stores in
// order). A reader that crossed that window, which the callers' ordering
// rules out (each reads bn before it publishes close bn + 2), halts rather
// than return another block's record.
@halts("unreviewed") fn r3_tag_is(off: Off, bn: R3Close) -> u64 {
    if off > R3_SHB_W || r3_shr(off) != wadd(bn, 1) {
        return r3_halt(R3_HALT + 58);
    }
    return 0;
}

// The parent, after r3_root(bn) and before block bn + 2 closes: the
// number of storage-root records of block bn (every account its writes
// changed; R3_SR_NONE when the records are gone or one worker's overflowed).
@total fn r3_sroot_n(bn: R3Close) -> u64 {
    let tot = 0;
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let so = r3_soff(w, bn & 1);
        if r3_shr(so + 16) != wadd(bn, 1) || r3_shr(so + 8) != 0 {
            return R3_SR_NONE;
        }
        let c = r3_shr(so);
        // the count read under the tag too: rewritten since, the records
        // are gone
        if r3_shr(so + 16) != wadd(bn, 1) {
            return R3_SR_NONE;
        }
        tot = wadd(tot, c);
        w = w + 1;
    }
    return tot;
}

// Record k of block bn: the hashed owner to owner32, the storage root to
// root32; 1 when the account exists, 0 when it was deleted, R3_SR_NONE when k
// is past the records.
@span(owner32, 32, root32, 32) fn r3_sroot_get(bn: R3Close, k: u64, owner32: u64, root32: StorageRoot) -> u64 {
    let rem = k;
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let so = r3_soff(w, bn & 1);
        r3_tag_is(so + 16, bn);
        let n = r3_shr(so);
        // the count under the tag as well: a worker skipped by a count
        // rewritten since would map k to another record
        r3_tag_is(so + 16, bn);
        if rem < n && rem < R3_SRCAP {
            let rec = mpt_sl(r3_sh(), R3_SHB, wadd(so, 64 + R3_SRE * rem), R3_SRE);
            rlp_copy_from(owner32, 32, 0, rec, R3_SRE, 0, 32);
            rlp_copy_from(root32, 32, 0, rec, R3_SRE, 32, 32);
            let ex = load64(rec + 64);
            r3_tag_is(so + 16, bn);
            return ex;
        }
        rem = wsub(rem, n);
        w = w + 1;
    }
    return R3_SR_NONE;
}

// ---- v2 bucket records: flat merges ----
// v2's merges (store/v2_merge.tl) install a dirty bucket's summary from a
// record instead of rebuilding it from its leaves. For every v2 trie with
// a bucket depth D >= 1 (the provider's r3p_depth at the root block's first
// write, kept until r3 restarts), each worker counts the leaves of every
// bucket its writes touch: the provider's count at the base (r3p_cnt) plus
// one per leaf a write made and minus one per leaf a delete removed, so a
// count is exact at every close whatever the node's moves. At a close each
// bucket the block touched is walked in the freshly hashed trie down to
// depth D and written as a record (R3_BKE: v2's V2K_SE entry and V2_VE
// value): EMPTY, LEAF (key, value) or NODE (lcp, the branch's hash, a key
// under it), with its count. A record whose walk and count disagree is not
// written (r3_bkbad counts them: a bug's mark); v2 rebuilds such a bucket.

const R3_BMCAP = 1048576;
var r3_bmrb: [u64; 1048576];   // root block + 1 (0: empty)
var r3_bmb: [u64; 1048576];    // bucket index
var r3_bmc: [u64; 1048576];    // leaf count
var r3_bmep: [u64; 1048576];   // block epoch (r3_cur) last touched
var r3_bdl: [u64; 1048576];    // this block's touched entries
@range(1048576) var r3_nbd: u64;
var r3_nbm: u64;
var r3_bkfull: u64;            // 1: the map or a list overflowed (no records until a restart)
var r3_bkbad: u64;             // records not written: walk and count disagree
var r3_bkn: u64;               // records written
var r3_wd: u64;                // the last walk's leaf delta: 1 made, 2^64 - 1 removed, 0 none
var r3_bkrec: [u8; 296];

// Root block rb's v2 bucket depth (0: no records), asked once.
@total fn r3_bk_depth(rb: u64) -> u64 {
    let v = r3_g(rb, R3_W_BD);
    if v != 0 {
        return v - 1;
    }
    r3_rb_okb(rb);
    let d = r3p_depth(r3_st(rb), bufaddr(r3_okb));
    if d > 6 {
        d = 0;
    }
    r3_s(rb, R3_W_BD, d + 1);
    return d;
}

@total fn r3_bm_h(rb: u64, b: u64) -> u64 {
    let h = rotl(rb, 37) ^ rotl(b, 11) ^ b ^ (rb << 7);
    h = h ^ (h >> 17) ^ (h >> 31);
    return h & (R3_BMCAP - 1);
}

// The map entry of bucket b of root block rb at depth d (made with the
// provider's base count): its index, or R3_BMCAP when the map is full.
@total fn r3_bm_get(rb: u64, b: u64, d: u64) -> u64 {
    let i = r3_bm_h(rb, b);
    let l = 0;
    while l < 64 && r3_bmrb[i] != 0 fuel 64 {
        if r3_bmrb[i] == rb + 1 && r3_bmb[i] == b {
            return i;
        }
        i = (i + 1) & (R3_BMCAP - 1);
        l = l + 1;
    }
    if l == 64 || r3_nbm >= R3_BMCAP / 2 {
        r3_bkfull = 1;
        return R3_BMCAP;
    }
    if r3_bmrb[i] == 0 {
        r3_bmrb[i] = rb + 1;
        r3_bmb[i] = b;
        r3_bmep[i] = 0;
        r3_rb_okb(rb);
        r3_prefix_kb(0, 1, 16);
        r3_bmc[i] = r3p_cnt(r3_st(rb), bufaddr(r3_okb), bufaddr(r3_kb), d);
        r3_nbm = wadd(r3_nbm, 1);
    }
    return i;
}

// After a write of key r3_kw to root block rb (r3_wd its leaf delta): its
// bucket's count and this block's list.
@total fn r3_bk_note(rb: u64) -> u64 {
    if r3_bkfull == 1 || r3_canary == 12 {
        return 0;
    }
    let d = r3_bk_depth(rb);
    if d == 0 || d > 6 {
        return 0;
    }
    let wd = r3_wd;
    let b = r3_kw[0] >> (64 - (d << 2));
    let e = r3_bm_get(rb, b, d);
    if e >= R3_BMCAP {
        return 0;
    }
    if r3_canary != 13 {
        r3_bmc[e] = wadd(r3_bmc[e], wd);
    }
    if r3_bmep[e] != r3_cur {
        let n = r3_nbd;
        if n >= R3_BMCAP - 1 {
            r3_bkfull = 1;
            return 0;
        }
        r3_bmep[e] = r3_cur;
        r3_bdl[n] = e;
        r3_nbd = n + 1;
    }
    return 0;
}

// Bucket b (depth d) of root block rb as a record at r3_bkrec: 1, or 0 when
// the walk and the count disagree.
@total fn r3_bk_sum(rb: u64, b: u64, d: u64, cnt: u64) -> u64 {
    if d < 1 || d > 6 {
        return 0;
    }
    let rec = bufaddr(r3_bkrec);
    pf_zero(rec, 296);
    pf_w64(rec, 296, 0, r3_st(rb));
    pf_w64(rec, 296, 8, d);
    pf_w64(rec, 296, 16, b);
    if rb != 1 {
        r3_kstore(rb, mpt_sl(rec, 296, 24, 32));
    }
    r3_kw[0] = b << (64 - (d << 2));
    r3_kw[1] = 0;
    r3_kw[2] = 0;
    r3_kw[3] = 0;
    let s = mpt_sl(rec, 296, 56, 80);
    let loc = r3_cloc(rb, r3_knib(0));
    let ld = 1;
    let it = 0;
    while it < 140 fuel 140 {
        it = it + 1;
        let c = r3_wget(loc);
        if c == R3_LZ {
            c = r3_lazy_mat(loc, 0, ld, 16);
        }
        if c == 0 {
            return r3_bk_kind(0, cnt);
        }
        let hd = r3_g(c, 0);
        let k = R3Kind(hd & 255);
        if k == R3Kind.Leaf || k == R3Kind.Long {
            if r3_lcpk(c) < d {
                return r3_bk_kind(0, cnt);
            }
            let vl = (hd >> 48) & 65535;
            if vl > 152 || vl == 0 {
                return 0;
            }
            r3_kstore(c, mpt_sl(s, 80, 32, 32));
            store8(s + 64, 1);
            store8(s + 65, 64);
            store8(s + 66, 1);
            pf_w32(s, 80, 68, 1);
            pf_w64(rec, 296, 136, vl);
            rlp_copy_from(rec, 296, 144, r3_pool(), R3_PB, r3_bo(c, R3_B_VAL), vl);
            return r3_bk_kind(1, cnt);
        }
        if k != R3Kind.Branch && k != R3Kind.Stub {
            return 0;
        }
        let bx = (hd >> 24) & 255;
        let m = bx;
        if m > d {
            m = d;
        }
        if r3_lcpk(c) < m {
            return r3_bk_kind(0, cnt);
        }
        if bx >= d {
            // the branch's own reference: its hash (a node under 32 bytes
            // is hashed here, as v2 names every NODE by its hash)
            let rl = (hd >> 32) & 255;
            if rl == 33 {
                rlp_copy_from(s, 80, 0, r3_pool(), R3_PB, r3_bo(c, 41), 32);
            } else if rl > 0 && rl < 33 {
                st_keccak256(mpt_sl(r3_pool(), R3_PB, r3_bo(c, 40), rl), rl, mpt_sl(s, 80, 0, 32));
            } else {
                return 0;
            }
            r3_kstore(c, mpt_sl(s, 80, 32, 32));
            store8(s + 64, 2);
            store8(s + 65, bx);
            store8(s + 66, 1);
            pf_w32(s, 80, 68, cnt & 0xFFFFFFFF);
            if cnt < 2 || cnt > 4294967295 {
                r3_bkbad = wadd(r3_bkbad, 1);
                return 0;
            }
            return 1;
        }
        if k == R3Kind.Stub {
            // never along a written path; revealed, then walked again
            r3_sloc = loc;
            r3_reveal(rb, c);
            r3_kw[0] = b << (64 - (d << 2));
            r3_kw[1] = 0;
            r3_kw[2] = 0;
            r3_kw[3] = 0;
        } else {
            loc = r3_cloc(c, r3_knib(bx));
            ld = wadd(bx, 1);
        }
    }
    return 0;
}

// An EMPTY (kind 0) or LEAF (1) record's count checked: 1, or 0 (counted).
@total fn r3_bk_kind(kind: u64, cnt: u64) -> u64 {
    if cnt != kind {
        r3_bkbad = wadd(r3_bkbad, 1);
        return 0;
    }
    return 1;
}

// Worker v's bucket-record area for parity q.
@total fn r3_boff(v: u64, q: u64) -> u64 {
    return R3_BOFF + (2 * (v & 15) + (q & 1)) * R3_BKB;
}

// This block's touched buckets of the storage tries (acct 0) or of the
// account trie (acct 1) into this worker's area for parity q; the account
// pass ends the block's list.
@total fn r3_bk_export(q: u64, acct: u64) -> u64 {
    let bo = r3_boff(r3_w, q);
    if acct == 0 {
        // the area's tag first: a reader of the block two closes back sees
        // its records gone before any of them is rewritten (r3_bk_get)
        if r3_canary != 23 {
            r3_shw(bo + 16, 0);
        }
        r3_shw(bo, 0);
        r3_shw(bo + 8, r3_bkfull);
    }
    let n = r3_shr(bo);
    let i = 0;
    while i < r3_nbd && i < R3_BMCAP fuel 1048576 {
        let e = r3_bdl[i] & (R3_BMCAP - 1);
        let rb = r3_bmrb[e];
        let want = 0;
        if rb != 0 {
            if rb == 2 && acct == 1 {
                want = 1;
            }
            if rb != 2 && acct == 0 {
                want = 1;
            }
        }
        if want == 1 {
            let r = wsub(rb, 1);
            let d = r3_bk_depth(r);
            if d >= 1 && d <= 6 && r3_bkfull == 0 {
                if n >= R3_BKCAP {
                    r3_shw(bo + 8, 1);
                } else if r3_bk_sum(r, r3_bmb[e], d, r3_bmc[e]) == 1 && (r3_canary != 14 || n != 0) {
                    rlp_copy_from(r3_sh(), R3_SHB, wadd(bo, 64 + R3_BKE * n), bufaddr(r3_bkrec), 296, 0, R3_BKE);
                    n = n + 1;
                    r3_bkn = wadd(r3_bkn, 1);
                }
            }
        }
        i = i + 1;
    }
    r3_shw(bo, n);
    if r3_bkfull != 0 {
        r3_shw(bo + 8, 1);
    }
    if acct == 1 {
        r3_nbd = 0;
        r3_shw(bo + 16, wadd(r3_blk_q, 1));
    }
    return 0;
}

// Tests and benches with an inline engine: every root block's cached bucket
// depth and every bucket count forgotten (asked again at the next write:
// the provider must then count the state r3 holds, as of the last close).
// A forked engine adopts new depths at its restart instead.
@total fn r3_bk_reset() -> u64 {
    let i = 0;
    while i < R3_BMCAP fuel 1048576 {
        r3_bmrb[i] = 0;
        i = i + 1;
    }
    r3_nbm = 0;
    r3_nbd = 0;
    r3_bkfull = 0;
    let j = 0;
    while j < R3_DCAP fuel 2097152 {
        let rb = r3_dir[j];
        if rb != 0 {
            r3_s(rb, R3_W_BD, 0);
        }
        j = j + 1;
    }
    r3_s(1, R3_W_BD, 0);
    return 0;
}

// Every bucket-record area's header zeroed (a restart).
@total fn r3_bk_clear() -> u64 {
    let x = 0;
    while x < 32 fuel 32 {
        let bo = R3_BOFF + x * R3_BKB;
        r3_shw(bo, 0);
        r3_shw(bo + 8, 0);
        r3_shw(bo + 16, 0);
        x = x + 1;
    }
    return 0;
}

// The parent, after r3_root(bn) and before block bn + 2 closes: the number
// of v2 bucket records of block bn, or R3_SR_NONE when they are gone or a
// worker's overflowed (v2 then rebuilds the block's buckets itself).
@total fn r3_bk_n(bn: R3Close) -> u64 {
    let tot = 0;
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let bo = r3_boff(w, bn & 1);
        if r3_shr(bo + 16) != wadd(bn, 1) || r3_shr(bo + 8) != 0 {
            return R3_SR_NONE;
        }
        let c = r3_shr(bo);
        if r3_shr(bo + 16) != wadd(bn, 1) {
            return R3_SR_NONE;
        }
        tot = wadd(tot, c);
        w = w + 1;
    }
    return tot;
}

// Record k of block bn (R3_BKE bytes) to out: 1, or 0 past the records.
@span(out, 296) fn r3_bk_get(bn: R3Close, k: u64, out: u64) -> u64 {
    let rem = k;
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let bo = r3_boff(w, bn & 1);
        r3_tag_is(bo + 16, bn);
        let n = r3_shr(bo);
        r3_tag_is(bo + 16, bn);
        if rem < n && rem < R3_BKCAP {
            rlp_copy_from(out, 296, 0, r3_sh(), R3_SHB, wadd(bo, 64 + R3_BKE * rem), R3_BKE);
            r3_tag_is(bo + 16, bn);
            return 1;
        }
        rem = wsub(rem, n);
        w = w + 1;
    }
    return 0;
}

// Phase 2: the accounts of this worker's nibbles.
var r3_acs: [u8; 2048];   // this worker's account slots' summaries (16 records)

@halts("unreviewed") fn r3_phase2(q: u64) -> u64 {
    // the storage slots every worker exported, for the owners whose account
    // nibble is mine
    let v = 0;
    while v < r3_r && v < R3_WMAX fuel 16 {
        let xo = r3_xoff(v, q);
        let cnt = r3_shr(xo);
        if cnt > R3_XCAP {
            return r3_halt(R3_HALT + 46);
        }
        let k = 0;
        while k < cnt && k < R3_XCAP fuel 65536 {
            let r = xo + 64 + R3_XE * k;
            r3_kload(mpt_sl(r3_sh(), R3_SHB, r, 32), 1);
            if r3_wof(r3_ow[0] >> 60) == r3_w {
                let rb = r3_owner();
                r3_pend(rb);
                if r3_g(rb, 8) == 0 {
                    r3_cache_load(rb);
                }
                r3_cache_put(r3_g(rb, 8), r3_shr(r + 32), r3_sh(), R3_SHB, r);
                r3_s(rb, 7, r3_g(rb, 7) | R3_A_STOR);
            }
            k = k + 1;
        }
        v = v + 1;
    }
    // the account leaves (each one's storage root exported for the caller)
    let so0 = r3_soff(r3_w, q);
    // the tag first, as r3_bk_export does (r3_sroot_get)
    if r3_canary != 23 {
        r3_shw(so0 + 16, 0);
    }
    r3_shw(so0, 0);
    r3_shw(so0 + 8, 0);
    let i = 0;
    while i < r3_nal && i < R3_TCAP fuel 1048576 {
        let rb2 = r3_al[i];
        let f = r3_g(rb2, 7);
        let j = 0;
        while j < 4 fuel 4 {
            r3_kw[j] = r3_g(rb2, 1 + j);
            j = j + 1;
        }
        if (f & R3_A_PUT) != 0 {
            if (f & (R3_A_STOR | R3_A_WIPED)) != 0 {
                if (f & R3_A_STOR) == 0 {
                    rlp_copy_from(bufaddr(r3_dg), 32, 0, bufaddr(r3_eroot), 32, 0, 32);
                } else {
                    r3_cache_root(rb2);
                }
            } else {
                let lf = r3_get(1);
                if lf == 0 {
                    rlp_copy_from(bufaddr(r3_dg), 32, 0, bufaddr(r3_eroot), 32, 0, 32);
                } else {
                    let so = r3_sroot_off(lf);
                    rlp_copy_from(bufaddr(r3_dg), 32, 0, r3_pool(), R3_PB, r3_bo(lf, R3_B_VAL + so), 32);
                }
                j = 0;
                while j < 4 fuel 4 {
                    r3_kw[j] = r3_g(rb2, 1 + j);
                    j = j + 1;
                }
            }
            let vl = r3_acct_enc(r3_g(rb2, 9));
            r3_sroot_out(so0, rb2, bufaddr(r3_dg), 1);
            r3_put(1, vl);
            r3_bk_note(1);
        } else if (f & R3_A_WIPED) != 0 {
            r3_sroot_out(so0, rb2, bufaddr(r3_eroot), 0);
            r3_del(1);
            r3_bk_note(1);
        } else if (f & R3_A_STOR) != 0 {
            let lf2 = r3_get(1);
            if lf2 == 0 {
                r3_err = R3Err.NoAcct;
                return r3_halt(R3_HALT + R3Err.NoAcct);
            }
            let so2 = r3_sroot_off(lf2);
            r3_cache_root(rb2);
            let vl2 = r3_vlen(lf2);
            rlp_copy_from(bufaddr(r3_vb), 256, 0, r3_pool(), R3_PB, r3_bo(lf2, R3_B_VAL), vl2);
            rlp_copy_from(bufaddr(r3_vb), 256, so2, bufaddr(r3_dg), 32, 0, 32);
            r3_sroot_out(so0, rb2, bufaddr(r3_dg), 1);
            j = 0;
            while j < 4 fuel 4 {
                r3_kw[j] = r3_g(rb2, 1 + j);
                j = j + 1;
            }
            r3_put(1, vl2);
            r3_bk_note(1);
        }
        r3_s(rb2, 7, f & 8);
        i = i + 1;
    }
    r3_nal = 0;
    // the account trie's slots
    r3_collect_rb(1);
    r3_run_jobs();
    let mine = r3_mine();
    let mt = r3_g(1, R3_W_XM);
    let n = 0;
    while n < 16 fuel 16 {
        if ((mine >> n) & 1) == 1 && ((mt >> n) & 1) == 1 {
            r3_summary(bufaddr(r3_acs), 2048, (n << 7), 1, n);
        }
        n = n + 1;
    }
    r3_shw(so0 + 16, wadd(r3_blk_q, 1));
    // the account trie's dirty buckets (its slots were hashed just above)
    r3_bk_export(q, 1);
    r3_s(1, R3_W_XM, 0);
    let ao = R3_AOFF + 2048 * (q & 1);
    n = 0;
    while n < 16 fuel 16 {
        if ((mine >> n) & 1) == 1 {
            rlp_copy_from(r3_sh(), R3_SHB, ao + (n << 7), bufaddr(r3_acs), 2048, (n << 7), 128);
        }
        n = n + 1;
    }
    return 0;
}

// ---- waiting ----

var r3_twait: u64;

// Wait until every worker's word at ctl offset k is at least v (a worker
// that failed: its error).
@total @pre(k <= 1016) fn r3_wait_all(k: u64, v: u64) -> u64 {
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let off = 1024 * w + k;
        let it = 0;
        // the futex sleeps on the value the check read (a store since
        // then returns it at once), never on a second read of the word
        let cur = r3_shr(off);
        while cur < v && it < 1099511627776 fuel 1099511627776 {
            let e = r3_shr(1024 * w + 384);
            if e != 0 {
                return e;
            }
            it = it + 1;
            if it > r3_spin {
                r3s_wait(mpt_sl(r3_sh(), R3_SHB, off, 8), cur, 200000);
                if r3_isw == 0 && it % 64 == 0 && r3_inline == 0 {
                    let x = 0;
                    while x < r3_r && x < R3_WMAX fuel 16 {
                        if r3_wdead(x) == 1 {
                            return R3Err.Dead;
                        }
                        x = x + 1;
                    }
                }
            }
            cur = r3_shr(off);
        }
        w = w + 1;
    }
    return 0;
}

// The close of block bn (this worker), as a session (docs/TYPESTATE.md):
// its storage slots flushed and exported, then every worker's (the
// barrier), then its accounts and account slots, then (worker 0) the root;
// a step skipped, repeated or reordered is a compile error.
var r3_stat: [u64; 16];
var r3_cerr: u64;
var r3_ct: [u64; 5];

session R3Close {
    -> R3Flushed by r3_close_p1;
    R3Flushed -> R3Synced by r3_close_bar;
    R3Synced -> R3Combined by r3_close_p2;
    R3Combined -> by r3_close_end;
}

fn r3_close_p1(q: u64, bn: R3Close) -> R3Flushed {
    r3_ct[0] = r3s_now();
    r3_blk_q = bn;
    r3_phase1(q);
    r3_ct[1] = r3s_now();
    r3_shw(1024 * (r3_w & 15) + 192, wadd(bn, 1));
    r3s_wake(mpt_sl(r3_sh(), R3_SHB, 1024 * (r3_w & 15) + 192, 8));
    return 1;
}

// Every worker's phase 1 of bn done (0: a worker failed, r3_cerr says how).
fn r3_close_bar(f: R3Flushed, bn: R3Close) -> R3Synced {
    let e = r3_wait_all(192, wadd(bn, 1));
    if e != 0 {
        r3_cerr = e;
        return 0;
    }
    r3_ct[2] = r3s_now();
    return f;
}

fn r3_close_p2(s: R3Synced, q: u64, bn: R3Close) -> R3Combined {
    r3_phase2(q);
    r3_ct[3] = r3s_now();
    r3_shw(1024 * (r3_w & 15) + 256, wadd(bn, 1));
    r3s_wake(mpt_sl(r3_sh(), R3_SHB, 1024 * (r3_w & 15) + 256, 8));
    return s;
}

// Worker 0 folds the account trie's slots into root bn; every worker
// publishes its counters. 0, or a worker's error.
fn r3_close_end(c: R3Combined, q: u64, bn: R3Close) -> u64 {
    if r3_w == 0 {
        let e2 = r3_wait_all(256, wadd(bn, 1));
        if e2 != 0 {
            return e2;
        }
        let ro = R3_OOFF + 64 * (bn % 64);
        r3_combine(r3_sh(), R3_SHB, R3_AOFF + 2048 * (q & 1), 128, mpt_sl(r3_sh(), R3_SHB, ro + 8, 32));
        r3_shw(ro, wadd(bn, 1));
        r3_shw(320, wadd(bn, 1));
        r3s_wake(mpt_sl(r3_sh(), R3_SHB, 320, 8));
    }
    let t4 = r3s_now();
    r3_stat[0] = wadd(r3_stat[0], wsub(r3_ct[1], r3_ct[0]));
    r3_stat[1] = wadd(r3_stat[1], wsub(r3_ct[2], r3_ct[1]));
    r3_stat[2] = wadd(r3_stat[2], wsub(r3_ct[3], r3_ct[2]));
    r3_stat[3] = wadd(r3_stat[3], wsub(t4, r3_ct[3]));
    r3_stat[5] = r3_nhash;
    r3_stat[6] = r3_reveals;
    r3_stat[7] = r3_live;
    r3_stat[8] = wadd(r3_stat[8], 1);
    r3_stat[10] = r3s_cpu();
    r3_stat[11] = wadd(r3_ndefer, r3_nhot);
    r3_stat[12] = r3_nvisit;
    r3_stat[13] = r3_njobs;
    r3_stat[14] = r3_npass;
    r3_stat[15] = r3_nrec;
    let s = 0;
    while s < 16 fuel 16 {
        r3_shw(1024 * (r3_w & 15) + 448 + (s << 3), r3_stat[s]);
        s = s + 1;
    }
    r3_shw(1024 * (r3_w & 15) + R3_C_FOOT, r3_foot());
    r3_pub_nk();
    r3_cur = wadd(r3_cur, 1);
    return 0;
}

// This worker's live nodes by kind (leaf, branch, stub, long leaf, root
// block) at control word 584 on, its lazy children at 624 (r3_wstat 17..22).
@total fn r3_pub_nk() -> u64 {
    let s = 1;
    while s < 6 fuel 5 {
        r3_shw(1024 * (r3_w & 15) + 576 + (s << 3), r3_nk[s]);
        s = s + 1;
    }
    return r3_shw(1024 * (r3_w & 15) + 624, r3_nlazy);
}

@total fn r3_close_w(bn: R3Close) -> u64 {
    let q = bn & 1;
    let f = r3_close_p1(q, bn);
    if f == 0 {
        return R3Err.Seq;
    }
    let s = r3_close_bar(f, bn);
    if s == 0 {
        return r3_cerr;
    }
    let c = r3_close_p2(s, q, bn);
    if c == 0 {
        return R3Err.Seq;
    }
    return r3_close_end(c, q, bn);
}

// ---- prefetching walkers: each record LA ahead starts a walker that goes
// down its key's path one level per record applied, prefetching the next
// node, so the apply finds the path in cache ----

const R3_LA = 16;
var r3_wkn: [u64; 16];
var r3_wkk: [u64; 64];

// The root block of owner words o0..o3 if this worker has it (0: none).
@total fn r3_owner_find(o0: u64, o1: u64, o2: u64, o3: u64) -> u64 {
    let a = r3_oc[o0 & 63];
    if a != 0 && a < R3_PU - 16 {
        let on = r3_nd(a);
        if load64(on + 8) == o0 && load64(on + 16) == o1 && load64(on + 24) == o2 && load64(on + 32) == o3 {
            return a;
        }
    }
    let h = o0 ^ rotl(o1, 17) ^ rotl(o2, 31) ^ rotl(o3, 47);
    h = h ^ (h >> 29) ^ (h >> 41);
    let i = h & (R3_DCAP - 1);
    let l = 0;
    while l < 64 && r3_dir[i] != 0 fuel 64 {
        let rb = r3_dir[i];
        if r3_g(rb, 1) == o0 && r3_g(rb, 2) == o1 && r3_g(rb, 3) == o2 && r3_g(rb, 4) == o3 {
            return rb;
        }
        i = (i + 1) & (R3_DCAP - 1);
        l = l + 1;
    }
    return 0;
}

// Start walker s on the SLOT record at shared offset at.
@total @pre(at <= R3_SHB_REC) fn r3_wk_start(s: u64, at: u64) -> u64 {
    let rp = mpt_sl(r3_sh(), R3_SHB, at, 128);
    if load64(rp) != R3Rec.Slot {
        r3_wkn[s & 15] = 0;
        return 0;
    }
    return r3_wk_start_kv(s, mpt_sl(rp, 128, 16, 32), mpt_sl(rp, 128, 48, 32));
}

// Start walker s on the write of hashed slot slot of hashed owner own.
@total @span(own, 32, slot, 32) fn r3_wk_start_kv(s: u64, own: u64, slot: u64) -> u64 {
    let w = s & 15;
    r3_wkn[w] = 0;
    let o0 = bswap(load64(own));
    let o1 = bswap(load64(own + 8));
    let o2 = bswap(load64(own + 16));
    let o3 = bswap(load64(own + 24));
    r3_wkk[(w << 2)] = bswap(load64(slot));
    r3_wkk[(w << 2) + 1] = bswap(load64(slot + 8));
    r3_wkk[(w << 2) + 2] = bswap(load64(slot + 16));
    r3_wkk[(w << 2) + 3] = bswap(load64(slot + 24));
    let rb = r3_owner_find(o0, o1, o2, o3);
    if rb == 0 {
        return 0;
    }
    let c = r3_g(rb, R3_W_KID + (r3_wkk[(w << 2)] >> 60));
    if c != 0 {
        r3_pf(c);
    }
    r3_wkn[w] = c;
    return 0;
}

// Walker s one level down (its node was prefetched a record ago).
@total fn r3_wk_step(s: u64) -> u64 {
    let w = s & 15;
    let x = r3_wkn[w];
    if x == 0 {
        return 0;
    }
    let xn = r3_nd(x);
    let hd = load64(xn);
    if (hd & 255) != R3Kind.Branch {
        r3_wkn[w] = 0;
        return 0;
    }
    let b = (hd >> 24) & 63;
    let nib = (r3_wkk[(w << 2) + (b >> 4)] >> (60 - ((b & 15) << 2))) & 15;
    let c = load64(xn + 88 + (nib << 3));
    if c != 0 {
        r3_pf(c);
    }
    r3_wkn[w] = c;
    return 0;
}

// Every walker one level down: one call a record (the loop of r3_wk_step's
// body, its locals in registers).
@total fn r3_wk_all() -> u64 {
    let pool = r3_pool();
    let w = 0;
    while w < R3_LA fuel 16 {
        let x = r3_wkn[w];
        if x != 0 && x < R3_PU - 16 {
            let xn = mpt_sl(pool, R3_PB, x << 7, 216);
            let hd = load64(xn);
            if (hd & 255) != R3Kind.Branch {
                r3_wkn[w] = 0;
            } else {
                let b = (hd >> 24) & 63;
                let nib = (r3_wkk[(w << 2) + (b >> 4)] >> (60 - ((b & 15) << 2))) & 15;
                let c = load64(xn + 88 + (nib << 3));
                if c != 0 {
                    let a = wadd(pool, (c & 134217727) << 7);
                    prefetch(a);
                    prefetch(wadd(a, 64));
                    prefetch(wadd(a, 128));
                    prefetch(wadd(a, 192));
                }
                r3_wkn[w] = c;
            }
        }
        w = w + 1;
    }
    return 0;
}

// ---- write-set ranges (WSR): the executor's own write set, read in place ----
//
// xe's leader keeps every write of a block in a write-set ring (40-byte
// entries: kid | kind << 32 | (nibble + 1) << 40 @0, the value 32 BE @8)
// and every key in a key table (128 bytes a kid: hashed owner 32 @0, hashed slot 32 @32), shared
// mappings made before r3_start (docs/engine/xe_state_iface.md). It gives
// them to r3 once (r3_ws_attach, before r3_start: the workers inherit the
// addresses at the fork) and then posts one WSR record per range to every
// worker (r3_wsr) instead of a SLOT record per write. A SLOT entry (kind 0)
// carries its hashed slot's first nibble + 1 in bits 40..44 of word 0
// (R3_WS_NIB; kind is bits 32..39); 0 there means not carried, and then the
// kid's low nibble is that nibble (xe's kid classes, while emitters move to
// carrying it). So each worker applies only its own nibbles' SLOT entries
// and skips the rest without reading their keys; the worker that applies an
// entry checks the nibble it routed by against the key-table row's hashed
// slot (R3Err.Ws when they differ, or when bits 40..44 hold over 16); every other kind is the producer's (it posts
// those as ACCT and DEL records ahead of the WSR). The WSR sits in each ring
// at the producer's position, so records before and after it are ordered
// against its writes as any SLOT record's. Each entry goes through
// r3_apply_slot_kv straight from the ring and the key table (no copy, no
// hash). A worker applies a WSR in pieces: it returns to the drain loop
// for a hash-ahead pass every flush_ops writes and every R3_WSP entries,
// keeping its cursor (r3_wsr_*) private, and the record stays at the tail
// until its last entry is applied; then the worker publishes the record's
// mark at its control word 704, and the producer keeps the range and the
// key-table rows it names until every worker's mark reaches it (r3_ws_done).
// The lookahead: own entries are queued R3_WSQ ahead of the apply (their
// key-table rows prefetched as they are queued) and a walker starts R3_LA
// queued entries ahead, as for SLOT records.
const R3_WSE = 40;         // a write-set entry
const R3_WSKE = 128;       // a key-table row
const R3_WSQ = 32;         // own entries queued ahead (a power of two, >= 2 R3_LA)
const R3_WSP = 4096;       // entries scanned or applied per piece

var r3_wsb: u64;           // the write-set ring (r3_ws_attach)
@range(268435456) var r3_wscap: u64;
var r3_ktb: u64;           // the key table
@range(268435456) var r3_ktcap: u64;
var r3_wsr_on: u64;        // 1: the WSR at the tail is partly applied
var r3_wsr_scan: u64;      // its next entry to scan
var r3_wsr_end: u64;       // its end
var r3_wsr_mark: u64;      // its mark
var r3_wsq: [u64; 32];     // own SLOT entries scanned, not applied yet
var r3_wsq_h: u64;
var r3_wsq_t: u64;
var r3_nws: u64;           // write-set entries applied (stats)
var r3_wss: u64;           // write-set entries skipped by kind (not a slot: the producer's), published at word 712
const R3_WS_NIB = 40;      // word 0's bits 40..44: the hashed slot's first nibble + 1 (0: not carried, the kid's low nibble)
const R3_WS_KMASK = 4294959359; // word 0 >> 32 without the nibble bits: 0 for a SLOT entry

// The nibble write-set word kk routes by: its carried nibble, else its
// kid's low nibble; over 15 when the carried field is malformed (17..31).
@total fn r3_ws_nib(kk: u64) -> u64 {
    let c = (kk >> R3_WS_NIB) & 31;
    if c == 0 {
        return kk & 15;
    }
    return c - 1;
}

// Write-set entry i (a monotonic index, masked) and kid's key-table row.
@trusted("r3_wsb is 0 or the R3_WSE * r3_wscap-byte shared mapping r3_ws_attach was given (its contract; r3_wscap a power of two, both set only there, before the workers fork); i is masked by r3_wscap - 1; halts on 0") @span(return, R3_WSE) fn r3_wse(i: u64) -> u64 {
    if r3_wsb == 0 || r3_wscap == 0 {
        exit(R3_HALT + R3Err.Ws);
    }
    return r3_wsb + R3_WSE * (i & (r3_wscap - 1));
}

@trusted("r3_ktb is 0 or the R3_WSKE * r3_ktcap-byte shared mapping r3_ws_attach was given (its contract; r3_ktcap a power of two, both set only there, before the workers fork); kid is masked by r3_ktcap - 1; halts on 0") @span(return, R3_WSKE) fn r3_kte(kid: u64) -> u64 {
    if r3_ktb == 0 || r3_ktcap == 0 {
        exit(R3_HALT + R3Err.Ws);
    }
    return r3_ktb + R3_WSKE * (kid & (r3_ktcap - 1));
}

// One piece of the WSR record at rp: 1 when its last entry is applied (the
// mark published), 0 when a piece ended first (a hash-ahead pass is due,
// or R3_WSP entries went by; the cursor stays), 2 on an error (the err
// word set).
@span(rp, 128) fn r3_wsr_step(rp: u64) -> u64 {
    let ro = 1024 * (r3_w & 15);
    if r3_wsb == 0 || r3_ktb == 0 {
        r3_shw(ro + 384, R3Err.Ws);
        return 2;
    }
    if r3_wsr_on == 0 {
        let n = load64(rp + 16);
        if n > r3_wscap {
            r3_shw(ro + 384, R3Err.Ws);
            return 2;
        }
        r3_wsr_scan = load64(rp + 8);
        r3_wsr_end = wadd(r3_wsr_scan, n);
        r3_wsr_mark = load64(rp + 24);
        r3_wsq_h = 0;
        r3_wsq_t = 0;
        r3_wsr_on = 1;
    }
    let mine = r3_mine();
    let it = 0;
    while it < R3_WSP fuel 4096 {
        it = it + 1;
        // queue the next own SLOT entries (others' are skipped unread)
        let sc = 0;
        while wsub(r3_wsq_h, r3_wsq_t) < R3_WSQ && r3_wsr_scan != r3_wsr_end && sc < 64 fuel 64 {
            let kk = load64(r3_wse(r3_wsr_scan));
            let nb = r3_ws_nib(kk);
            if ((kk >> 32) & R3_WS_KMASK) != 0 {
                r3_wss = wadd(r3_wss, 1);
            } else if nb > 15 {
                r3_shw(ro + 384, R3Err.Ws);
                return 2;
            } else if ((mine >> nb) & 1) == 1 {
                r3_wsq[r3_wsq_h & (R3_WSQ - 1)] = r3_wsr_scan;
                prefetch(r3_kte(kk & 4294967295));
                r3_wsq_h = wadd(r3_wsq_h, 1);
            }
            r3_wsr_scan = wadd(r3_wsr_scan, 1);
            sc = sc + 1;
        }
        if r3_wsq_h == r3_wsq_t {
            if r3_wsr_scan == r3_wsr_end {
                r3_wsr_on = 0;
                r3_shw(ro + 712, r3_wss);
                r3_shw(ro + 704, r3_wsr_mark);
                return 1;
            }
        } else {
            if r3_canary != 4 {
                if wsub(r3_wsq_h, r3_wsq_t) > R3_LA {
                    let ja = r3_wsq[wadd(r3_wsq_t, R3_LA) & (R3_WSQ - 1)];
                    let ka = r3_kte(load64(r3_wse(ja)) & 4294967295);
                    r3_wk_start_kv(wadd(r3_wsq_t, R3_LA), mpt_sl(ka, R3_WSKE, 0, 32), mpt_sl(ka, R3_WSKE, 32, 32));
                }
                r3_wk_all();
            }
            let e = r3_wse(r3_wsq[r3_wsq_t & (R3_WSQ - 1)]);
            r3_wsq_t = wadd(r3_wsq_t, 1);
            let kk = load64(e);
            let ke = r3_kte(kk & 4294967295);
            // the nibble the entry was routed by (carried, or the kid's
            // class) must be its slot's first nibble, or the write would
            // land in another worker's subtrie
            if (load8(ke + 32) >> 4) != r3_ws_nib(kk) {
                r3_shw(ro + 384, R3Err.Ws);
                return 2;
            }
            // canary 15: the range's last own entry is dropped
            if r3_canary != 15 || r3_wsq_h != r3_wsq_t || r3_wsr_scan != r3_wsr_end {
                r3_apply_slot_kv(mpt_sl(ke, R3_WSKE, 0, 32), mpt_sl(ke, R3_WSKE, 32, 32), mpt_sl(e, R3_WSE, 8, 32));
                r3_nrec = wadd(r3_nrec, 1);
                r3_nws = wadd(r3_nws, 1);
            }
            if r3_flush_ops != 0 && r3_ops >= r3_flush_ops {
                return 0;
            }
        }
    }
    return 0;
}

// Apply the records in this worker's ring: returns 1 after a CLOSE (its
// block done), 2 on STOP, 0 when the ring is empty.
@run @halts("unreviewed") fn r3_drain() -> u64 {
    let ro = 1024 * (r3_w & 15);
    let head = r3_shr(ro);
    let tail = r3_shr(ro + 128);
    let rbase = R3_ROFF + R3_RB * (r3_w & 15);
    if tail > head {
        // records past the published head were taken: something other
        // than the parent's r3_head published into this ring (a forked
        // copy of the producer); stop rather than wait forever
        r3_shw(ro + 384, R3Err.Seq);
        return 2;
    }
    if tail == head {
        return 0;
    }
    // apply time: this call's, less its hash-ahead passes (two clock reads
    // a call, not a record)
    let ta = r3s_now();
    let tfl = 0;
    let it = 0;
    while tail < head && it < R3_RCAP fuel 65536 {
        it = it + 1;
        let at = rbase + ((tail & (R3_RCAP - 1)) << 7);
        if r3_canary != 4 {
            if wadd(tail, R3_LA) < head {
                r3_wk_start(wadd(tail, R3_LA), rbase + ((wadd(tail, R3_LA) & (R3_RCAP - 1)) << 7));
            }
            r3_wk_all();
        }
        r3_nrec = wadd(r3_nrec, 1);
        let rp = mpt_sl(r3_sh(), R3_SHB, at, 128);
        let kind = R3Rec(load64(rp));
        if kind == R3Rec.Slot {
            // applied from the ring: the producer does not reuse a record
            // before the tail passes it
            r3_apply_slot_at(rp);
            tail = tail + 1;
        } else if kind == R3Rec.Wsr {
            // its entries count as records (r3_wsr_step), not the record
            r3_nrec = wsub(r3_nrec, 1);
            let ws = r3_wsr_step(rp);
            if ws == 2 {
                r3_shw(ro + 128, tail);
                return 2;
            }
            if ws == 1 {
                tail = tail + 1;
            }
        } else if r3_rec_copy(rp) != R3_RE {
            return r3_halt(R3_HALT);
        } else if kind == R3Rec.Acct {
            if tail + 1 >= head {
                // its ACCT2 is not published yet
                r3_shw(ro + 128, tail);
                r3_stat[4] = wadd(r3_stat[4], wsub(wsub(r3s_now(), ta), tfl));
                return 0;
            }
            let at2 = rbase + (((tail + 1) & (R3_RCAP - 1)) << 7);
            rlp_copy_from(bufaddr(r3_rec), 256, 128, r3_sh(), R3_SHB, at2, R3_RE);
            r3_apply_acct();
            tail = tail + 2;
        } else if kind == R3Rec.Del {
            r3_apply_del();
            tail = tail + 1;
        } else if kind == R3Rec.Warm {
            r3_warm_add();
            tail = tail + 1;
        } else if kind == R3Rec.Evict {
            r3_apply_evict();
            tail = tail + 1;
        } else if kind == R3Rec.Close {
            let bn = pf_r64(bufaddr(r3_rec), 256, 8);
            tail = tail + 1;
            r3_shw(ro + 128, tail);
            r3_stat[4] = wadd(r3_stat[4], wsub(wsub(r3s_now(), ta), tfl));
            let e = r3_close_w(bn);
            if e != 0 {
                r3_shw(ro + 384, e);
                return 2;
            }
            return 1;
        } else if kind == R3Rec.Stop {
            tail = tail + 1;
            r3_shw(ro + 128, tail);
            return 2;
        } else {
            r3_shw(ro + 384, R3Err.Seq);
            return 2;
        }
        if r3_flush_ops != 0 && r3_ops >= r3_flush_ops {
            let tf = r3s_now();
            r3_inahead = 1;
            let i = 0;
            while i < r3_ntl && i < R3_TCAP fuel 1048576 {
                r3_collect_rb(r3_tl[i]);
                i = i + 1;
            }
            r3_run_jobs();
            r3_inahead = 0;
            r3_ops = 0;
            let df = wsub(r3s_now(), tf);
            tfl = wadd(tfl, df);
            r3_stat[9] = wadd(r3_stat[9], df);
        }
        if (it & 63) == 0 {
            r3_shw(ro + 128, tail);
        }
    }
    r3_shw(ro + 128, tail);
    r3_stat[4] = wadd(r3_stat[4], wsub(wsub(r3s_now(), ta), tfl));
    return 0;
}

// The setup every worker runs first: its account slots from the provider.
@total fn r3_wsetup() -> u64 {
    r3_isw = 1;
    let oi = 0;
    while oi < 64 fuel 64 {
        r3_oc[oi] = 0;
        oi = oi + 1;
    }
    // the JIT keccak: set up by r3_start in the parent, inherited here
    r3_one[0] = 0x80;
    st_keccak256(bufaddr(r3_one), 1, bufaddr(r3_eroot));
    // the account trie's root block is id 1, below the bump start (16)
    if r3_top == 0 {
        r3_top = 16;
    }
    let k = 0;
    while k < 112 fuel 112 {
        r3_s(1, k, 0);
        k = k + 1;
    }
    r3_s(1, 0, R3Kind.Root | (65535 << 48));
    r3s_huge(r3_pool(), R3_PB);
    r3_cur = 1;
    let mine = r3_mine();
    let n = 0;
    while n < 16 fuel 16 {
        if ((mine >> n) & 1) == 1 {
            r3_load_slot(1, n);
        }
        n = n + 1;
    }
    r3_s(1, R3_W_XM, mine);
    return 0;
}

// A forked worker's life.
@halts("unreviewed") fn r3_wmain(w: u64, ppid: u64) -> u64 {
    r3s_pdeath(ppid);
    r3_w = w;
    r3_wsetup();
    let ro = 1024 * (w & 15);
    let idle = 0;
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        it = it + 1;
        let r = r3_drain();
        if r == 2 {
            // r3_stop sleeps on this word until it is 1: wake it
            r3_shw(ro + R3_C_GONE, 1);
            r3s_wake(mpt_sl(r3_sh(), R3_SHB, ro + R3_C_GONE, 8));
            return r3s_exit(0);
        }
        if r == 1 {
            idle = 0;
        } else if r3_wq_i < r3_wq_n && r3_shr(ro) == r3_shr(ro + 128) {
            // nothing to apply: a step of the warm-up
            r3_warm_step();
            idle = 0;
        } else {
            idle = wadd(idle, 1);
            if idle > r3_spin {
                let h = r3_shr(ro);
                if h == r3_shr(ro + 128) {
                    r3s_wait(mpt_sl(r3_sh(), R3_SHB, ro, 8), h, 1000000);
                }
            }
        }
    }
    return r3s_exit(0);
}

// ---- the executor's API (the parent) ----

// Start R workers (1..16; inline 1: no fork, the parent applies the ring
// at each close). flush_ops: writes between hashing passes (0: only at
// the close). Returns 0, or 1 when a fork failed.
@total fn r3_start(r: u64, inline: u64, flush_ops: u64) -> u64 {
    if r3_started == 1 {
        return 0;
    }
    // the JIT keccak in this process before the workers fork (they inherit
    // its code), so nothing a restart runs allocates (r3_respawn)
    keccak_use_jit();
    if r3_bmj == 0 {
        r3_bmj = r3_bmj_build();
    }
    if r3_lmj == 0 {
        r3_lmj = r3_lmj_build();
    }
    if r3_bbj == 0 {
        r3_bbj = r3_bbj_build();
    }
    return r3_respawn(r, inline, flush_ops);
}

// A restart (W1's disk3 rebases r3 on the store now and then): the mapping
// of the first start again, its control words, export counts, account
// summaries and roots zeroed (the rings restart at 0 with the heads),
// instead of a new mapping per start. Every worker's write-set mark (704)
// and skip count (712) are in the control words: a mark left from before a
// stop must not make r3_ws_done report a range of the new workers done.
@total fn r3_reset_sh() -> u64 {
    pf_zero(mpt_sl(r3_sh(), R3_SHB, 0, R3_CTLB), R3_CTLB);
    r3_wq_post = 0;
    let x = 0;
    while x < R3_WMAX fuel 16 {
        r3_shw(r3_xoff(x, 0), 0);
        r3_shw(r3_xoff(x, 1), 0);
        x = x + 1;
    }
    pf_zero(mpt_sl(r3_sh(), R3_SHB, R3_AOFF, R3_SOFF - R3_AOFF), R3_SOFF - R3_AOFF);
    r3_sroot_clear();
    r3_bk_clear();
    return 0;
}

// This process becomes (again) the producer of a started r3 with empty
// rings (its forks' children see the token's page zero).
@total fn r3_reset_prod() -> u64 {
    r3_wsr_on = 0;
    r3_wss = 0;
    r3_started = 1;
    r3_ppid = r3s_getpid();
    r3_prod_set(1);
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        r3_head[w] = 0;
        r3_ptail[w] = 0;
        w = w + 1;
    }
    return 0;
}

// r3_start again after an r3_stop, without allocating (a run-phase restart:
// W1's disk3 rebases r3 on its store between blocks): the shared mapping of
// the first start (a first-use allocation) and the JIT keccak r3_start set
// up are reused. Returns as r3_start.
@halts("unreviewed") fn r3_respawn(r: u64, inline: u64, flush_ops: u64) -> u64 {
    if r3_started == 1 {
        return 0;
    }
    if r < 1 || r > R3_WMAX {
        return r3_halt(R3_HALT + 48);
    }
    r3_r = r;
    r3_inline = inline & 1;
    if r3_inline == 1 {
        r3_r = 1;
    }
    r3_flush_ops = flush_ops;
    if r3_ahset == 0 {
        r3_ahk = R3_AHK;
    }
    if r3_spin == 0 {
        r3_spin = 20000;
    }
    if r3_sh0 == 0 {
        r3_sh0 = r3s_shm(R3_SHB);
    } else {
        r3_reset_sh();
    }
    r3_remote = 0;
    r3_reset_prod();
    if r3_inline == 1 {
        r3_w = 0;
        r3_wsetup();
        r3_isw = 0;
        return 0;
    }
    let me = r3_ppid;
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let pid = r3s_fork();
        if pid > 18446744073709547520 {
            return 1;
        }
        if pid == 0 {
            r3_place();
            r3_wmain(w, me);
            return r3s_exit(0);
        }
        r3_pid[w] = pid;
        w = w + 1;
    }
    return 0;
}

// ---- workers forked by another process (docs/engine/r3_bound.md) ----
//
// Under disk3's stager the producer (the validator) stops r3's workers,
// resets the rings with r3_rings_reset, and the stager, which owns v2,
// forks the new workers with r3_fork_workers over the same shared mapping
// (made by r3_start before the stager forked), so their provider reads the
// stager's store. The producer stays the only process that publishes; the
// stager never holds the token (its page is zero there, and r3_fork_workers
// refuses a producer).

// After r3_stop, in the producer's process: the shared words and rings reset
// for r workers another process will fork (r3_fork_workers), this process
// the producer again. 0, or 1 when refused (r3 running, a worker, not the
// process that started r3, no mapping, r out of range).
@total fn r3_rings_reset(r: u64, flush_ops: u64) -> u64 {
    if r3_started == 1 || r3_isw == 1 || r3_sh0 == 0 || r3_ppid == 0 || r3s_getpid() != r3_ppid || r < 1 || r > R3_WMAX {
        return 1;
    }
    r3_r = r;
    r3_inline = 0;
    r3_flush_ops = flush_ops;
    r3_reset_sh();
    r3_remote = 1;
    r3_reset_prod();
    return 0;
}

// In another process forked from the producer after r3_start (disk3's
// stager): r workers forked over r3's shared mapping, each dying with this
// process; each child first makes the first ro_n (at most 32) regions listed
// at ro (a 512-byte table of address, length pairs: another store's shared,
// writable maps the workers must not write) read-only. Publishes each worker's pid at R3_C_PID. 0, or 1 when a
// fork failed (the started ones are published). Halts in the producer's
// process, in a worker, or without r3's mapping.
@span(ro, 512) fn r3_fork_workers(r: u64, flush_ops: u64, ro: u64, ro_n: u64) -> u64 {
    let me = r3s_getpid();
    if r3_isprod() == 1 || r3_isw == 1 || r3_sh0 == 0 || me == r3_ppid || r < 1 || r > R3_WMAX || ro_n > 32 {
        return r3_halt(R3_HALT + 52);
    }
    r3_r = r;
    r3_inline = 0;
    r3_flush_ops = flush_ops;
    if r3_ahset == 0 {
        r3_ahk = R3_AHK;
    }
    if r3_spin == 0 {
        r3_spin = 20000;
    }
    let w = 0;
    while w < r && w < R3_WMAX fuel 16 {
        let pid = r3s_fork();
        if pid > 18446744073709547520 {
            return 1;
        }
        if pid == 0 {
            r3_place();
            let k = 0;
            while k < ro_n && k < 32 fuel 32 {
                r3s_rdonly(pf_r64(ro, 512, wmul(k, 16)), pf_r64(ro, 512, wadd(wmul(k, 16), 8)));
                k = k + 1;
            }
            r3_wmain(w, me);
            return r3s_exit(0);
        }
        r3_pid[w] = pid;
        r3_shw(1024 * w + R3_C_PID, pid);
        w = w + 1;
    }
    return 0;
}

// In the forker: its workers that exited are reaped, and one that ended
// with a nonzero status (an exit code or a signal) counted, its pid and
// status kept (r3_reaped). The forker marks nothing in r3's words: the
// producer may be zeroing them for its next run (r3_rings_reset), and it
// finds a dead worker itself (r3_wdead). The workers still running.
@total fn r3_reap_forked() -> u64 {
    let n = 0;
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let pid = r3_pid[w];
        if pid != 0 {
            let g = r3s_reap(pid, 1);
            if g == pid {
                let st = r3s_wstatus();
                if st != 0 {
                    r3_rf_n = wadd(r3_rf_n, 1);
                    r3_rf_pid = pid;
                    r3_rf_st = st;
                }
                r3_pid[w] = 0;
            } else {
                n = wadd(n, 1);
            }
        }
        w = w + 1;
    }
    return n;
}

var r3_rf_n: u64;          // the forker: workers reaped with a nonzero status
var r3_rf_pid: u64;        // the last of them
var r3_rf_st: u64;         // its wait status (exit code << 8, or the signal)

// The forker's reaped-worker record: 0 the count, 1 the last one's pid,
// 2 its wait status.
@total fn r3_reaped(i: u64) -> u64 {
    if i == 0 {
        return r3_rf_n;
    }
    if i == 1 {
        return r3_rf_pid;
    }
    return r3_rf_st;
}

// The producer: 1 when worker w is gone (a child reaped, or another
// process's worker that left or no longer exists), else 0.
@total fn r3_wdead(w: u64) -> u64 {
    if w >= R3_WMAX {
        return 1;
    }
    if r3_remote == 0 {
        if r3s_reap(r3_pid[w], 1) != 0 {
            return 1;
        }
        return 0;
    }
    if r3_shr(1024 * w + R3_C_GONE) == 1 {
        return 1;
    }
    let pid = r3_shr(1024 * w + R3_C_PID);
    if pid == 0 {
        return 0;
    }
    if r3s_kill(pid, 0) > 18446744073709547520 {
        return 1;
    }
    return 0;
}

// Tests and tuning: a canary (1..3) or the idle spin before sleeping.
// The hash-ahead passes' depth cutoff: branches above depth k wait for the
// close (0: none wait; tests vary it).
@total fn r3_config_ahead(k: u64) -> u64 {
    if k <= 64 {
        r3_ahk = k;
        r3_ahset = 1;
    }
    return 0;
}

var r3_ahset: u64;

// Hot-leaf deferral on (default) or off (off 1).
@total fn r3_config_hot(off: u64) -> u64 {
    r3_nohot = off & 1;
    return 0;
}

@total fn r3_config(canary: u64, spin: u64) -> u64 {
    r3_canary = canary;
    if spin != 0 {
        r3_spin = spin;
    }
    return 0;
}

// Room for one record in ring w: its shared offset (the producer waits;
// inline, it applies the ring).
// Worker w's ring full: wait until its worker frees a record (the inline
// engine drains its rings itself). A cold path: the rings hold a block's
// records, and the wait is the workers' time, not this process's work.
@event("ring full: waits for r3's workers (the inline engine drains them)")
@halts("unreviewed") fn r3_slot_wait(w: u64) -> u64 {
    if w >= R3_WMAX {
        return r3_halt(R3_HALT + 49);
    }
    let it = 0;
    while wsub(r3_head[w], r3_ptail[w]) >= R3_RCAP - 2 && it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        if r3_inline == 1 {
            r3_isw = 1;
            r3_drain();
            r3_isw = 0;
        }
        r3_ptail[w] = r3_shr(1024 * w + 128);
        if r3_shr(1024 * w + 384) != 0 {
            r3_err = R3Err(r3_shr(1024 * w + 384));
            return r3_halt(R3_HALT + R3Err.Ring);
        }
        // a worker that died without saying so (its provider halted, a
        // kill) never drains its ring: stop instead of waiting forever
        if r3_inline == 0 && it % 65536 == 0 && r3_wdead(w) == 1 {
            r3_err = R3Err.Dead;
            return r3_halt(R3_HALT + R3Err.Dead);
        }
    }
    return 0;
}

@halts("unreviewed") fn r3_slot_at(w: u64) -> u64 {
    if w >= R3_WMAX {
        return r3_halt(R3_HALT + 49);
    }
    if wsub(r3_head[w], r3_ptail[w]) >= R3_RCAP - 2 {
        r3_slot_wait(w);
    }
    return R3_ROFF + R3_RB * w + ((r3_head[w] & (R3_RCAP - 1)) << 7);
}

@insns(90)
@total fn r3_publish(w: u64, k: u64) -> u64 {
    if w >= R3_WMAX {
        return 0;
    }
    r3_head[w] = wadd(r3_head[w], k);
    r3_shw(1024 * w, r3_head[w]);
    return 0;
}

// 32 bytes from s to d, four words (the publishes' keys and values: a fixed
// length, so their bounds are four loads and stores).
@insns(40)
@span(d, 32, s, 32) fn r3_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

// A storage write: owner and slot the 32-byte hashed keys, val the 32-byte
// big-endian value (zero deletes).
@refines(r3k_ref_step, r3k_abs) @span(owner, 32, slot, 32, val, 32) fn r3_slot(p: R3Prod, owner: u64, slot: u64, val: u64) -> u64 {
    let w = r3_wof(pf_r8(slot, 32, 0) >> 4);
    let at = r3_slot_at(w);
    let sh = r3_sh();
    pf_w64(sh, R3_SHB, at, R3Rec.Slot);
    r3_cp32(mpt_sl(sh, R3_SHB, at + 16, 32), owner);
    r3_cp32(mpt_sl(sh, R3_SHB, at + 48, 32), slot);
    r3_cp32(mpt_sl(sh, R3_SHB, at + 80, 32), val);
    return r3_publish(w, 1);
}

// An account's fields (the storage root is the engine's): addr its hashed
// key, nonce, balance (32 bytes BE), codehash, cc (32 bytes; zero: none).
@refines(r3k_ref_step, r3k_abs) @span(addr, 32, bal, 32, code, 32, cc, 32) fn r3_acct(p: R3Prod, addr: u64, nonce: Nonce, bal: u64, code: u64, cc: u64) -> u64 {
    let w = r3_wof(pf_r8(addr, 32, 0) >> 4);
    let at = r3_slot_at(w);
    let sh = r3_sh();
    pf_w64(sh, R3_SHB, at, R3Rec.Acct);
    pf_w64(sh, R3_SHB, at + 8, nonce);
    r3_cp32(mpt_sl(sh, R3_SHB, at + 16, 32), addr);
    r3_cp32(mpt_sl(sh, R3_SHB, at + 48, 32), bal);
    r3_cp32(mpt_sl(sh, R3_SHB, at + 80, 32), code);
    r3_head[w] = wadd(r3_head[w], 1);
    let at2 = r3_slot_at(w);
    pf_w64(sh, R3_SHB, at2, R3Rec.Acct2);
    r3_cp32(mpt_sl(sh, R3_SHB, at2 + 16, 32), cc);
    r3_head[w] = wsub(r3_head[w], 1);
    return r3_publish(w, 2);
}

// The account is gone: its leaf and its storage (a later r3_acct makes it
// again, with empty storage).
@refines(r3k_ref_step, r3k_abs) @span(addr, 32) fn r3_delacct(p: R3Prod, addr: u64) -> u64 {
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let at = r3_slot_at(w);
        let sh = r3_sh();
        pf_w64(sh, R3_SHB, at, R3Rec.Del);
        r3_cp32(mpt_sl(sh, R3_SHB, at + 16, 32), addr);
        r3_publish(w, 1);
        w = w + 1;
    }
    return 0;
}

// Eviction (docs/engine/r3_bound.md "Eviction"): every worker, at this
// point of its stream (between closes), moves its provider's view to view
// (r3p_advance: the provider's own token, such as a store generation),
// then frees whole every storage trie it holds that was last touched at or
// before close e and at least k closes ago; the next write to such an
// owner loads it from the provider as a first touch does. nb is the number
// of the next close (e < nb). The caller's contract: the view holds every
// block up to close e on the path r3 stands on, so an owner untouched since
// then reads back as r3 holds it.
@total fn r3_evict(p: R3Prod, e: R3Close, nb: R3Close, k: u64, view: u64) -> u64 {
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let at = r3_slot_at(w);
        let sh = r3_sh();
        pf_w64(sh, R3_SHB, at, R3Rec.Evict);
        pf_w64(sh, R3_SHB, at + 8, e);
        pf_w64(sh, R3_SHB, at + 16, nb);
        pf_w64(sh, R3_SHB, at + 24, k);
        pf_w64(sh, R3_SHB, at + 32, view);
        r3_publish(w, 1);
        w = w + 1;
    }
    r3_nevict = wadd(r3_nevict, 1);
    return 0;
}

var r3_nevict: u64;       // EVICT records the producer published

// The write set WSR records name ("write-set ranges" above): ws maps
// R3_WSE * wcap bytes and kt R3_WSKE * kcap bytes (wcap and kcap powers of
// two), shared mappings made before r3_start, so the workers it forks
// inherit them; the caller keeps them mapped while r3 runs. Before r3_start
// (or between r3_stop and r3_respawn) only: 0, or 1 when refused (r3
// running, a worker, a zero base or a size that is not a power of two).
@total fn r3_ws_attach(ws: u64, wcap: u64, kt: u64, kcap: u64) -> u64 {
    if r3_started == 1 || r3_isw == 1 || r3_isprod() == 1 {
        return 1;
    }
    if ws == 0 || kt == 0 || wcap < 16 || wcap > 268435456 || wcap & (wcap - 1) != 0 || kcap < 16 || kcap > 268435456 || kcap & (kcap - 1) != 0 {
        return 1;
    }
    r3_wsb = ws;
    r3_wscap = wcap;
    r3_ktb = kt;
    r3_ktcap = kcap;
    return 0;
}

// Worker w applies its own SLOT entries of [off, off + n) of the attached
// write set at this point of its ring, then publishes mark (r3_ws_done).
// The per-worker form lets a producer that sorted a range by first nibble
// give each worker only its own sub-range (worker w's nibbles are
// contiguous); every worker must get one record per range (n may be 0),
// with marks that never go down. 0, or 1 when no write set is attached or
// n is over the ring (nothing posted).
@total fn r3_wsr_w(p: R3Prod, w: u64, off: Off, n: u64, mark: u64) -> u64 {
    if r3_wsb == 0 || n > r3_wscap || w >= r3_r {
        return 1;
    }
    let at = r3_slot_at(w);
    let sh = r3_sh();
    pf_w64(sh, R3_SHB, at, R3Rec.Wsr);
    pf_w64(sh, R3_SHB, at + 8, off);
    pf_w64(sh, R3_SHB, at + 16, n);
    pf_w64(sh, R3_SHB, at + 24, mark);
    r3_publish(w, 1);
    r3s_wake(mpt_sl(r3_sh(), R3_SHB, 1024 * w, 8));
    return 0;
}

// Entries [off, off + n) of the attached write set (r3_ws_attach), in
// ring order, at this point of every worker's ring: each worker applies
// the SLOT entries of its nibbles (a kid's low nibble), as r3_slot of the
// key table's hashed owner and slot and the entry's value would; the
// producer posts the range's other kinds itself (r3_acct, r3_delacct)
// before it. Mark: off + n (r3_ws_done). 0, or 1 as r3_wsr_w.
@refines(xck_ref, xck_r3) @total fn r3_wsr(p: R3Prod, off: Off, n: u64) -> u64 {
    if r3_wsb == 0 || n > r3_wscap {
        return 1;
    }
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        r3_wsr_w(p, w, off, n, wadd(off, n));
        w = w + 1;
    }
    return 0;
}

// 1 when every worker finished every WSR whose mark is below or at end, so
// the write-set entries and key-table rows they name may be reused (the
// workers have read past them), else 0.
@total fn r3_ws_done(end: u64) -> u64 {
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        if r3_shr(1024 * w + 704) < end {
            return 0;
        }
        w = w + 1;
    }
    return 1;
}

// ---- the warm-up: a trie revealed ahead of its writes ----
// A worker starts with every storage trie unrevealed: the first write under
// each of a trie's buckets reveals the bucket (its leaves from the provider,
// r3_reveal) and the next pass hashes all of it. For a trie whose writes
// land everywhere (the Nonce precompile's expiring-nonce ring and seen
// set: random hashes over millions of slots) that is most of a close's work
// for the first ~20 blocks after every start (docs/engine/disk3_profile.md,
// 136-178 ms of root a block against 12-15). r3_warm(owner) asks every
// worker to reveal and hash that trie in its idle time: between records,
// one bucket a step (r3_get of the bucket's first key: the path's stubs
// revealed, the bucket's leaves inserted), its nibbles only, and a
// hash-ahead pass (r3_collect_rb, r3_run_jobs) every R3_WG steps and at the
// end. A reveal only expands stubs into what the provider says is under
// them, so the trie's contents and every root are unchanged; the pass
// hashes what the reveals made dirty (the close would). A worker counts the
// owners it finished at its control word 640 (r3_warm_done).
const R3_WQ = 8;           // owners queued at most
const R3_WG = 8;           // steps between hash-ahead passes
var r3_wq_ow: [u64; 32];   // their key words
var r3_wq_n: u64;          // owners queued
var r3_wq_i: u64;          // the one being revealed
var r3_wq_cur: u64;        // its next prefix
var r3_wq_end: u64;        // its prefixes (16^dp; 0: not started)
var r3_wq_dp: u64;         // their nibbles
var r3_wq_done: u64;
var r3_wq_steps: u64;      // stats: steps taken

// A WARM record (in r3_rec): its owner queued.
@total fn r3_warm_add() -> u64 {
    if r3_inline == 1 || r3_wq_n >= R3_WQ {
        return r3_warm_did(0);
    }
    let q = r3_wq_n;
    let j = 0;
    while j < 4 fuel 4 {
        r3_wq_ow[(q << 2) + j] = bswap(pf_r64(bufaddr(r3_rec), 256, 16 + (j << 3)));
        j = j + 1;
    }
    r3_wq_n = q + 1;
    return 0;
}

// The queued owner's hash-ahead pass.
@total fn r3_warm_hash(rb: u64) -> u64 {
    r3_inahead = 1;
    r3_collect_rb(rb);
    r3_run_jobs();
    r3_inahead = 0;
    return 0;
}

// One step: the next prefix of the owner being revealed.
@run(report) @halts("unreviewed") fn r3_warm_step() -> u64 {
    let q = r3_wq_i;
    if q >= r3_wq_n || q >= R3_WQ {
        return 0;
    }
    let j = 0;
    while j < 4 fuel 4 {
        r3_ow[j] = r3_wq_ow[(q << 2) + j];
        j = j + 1;
    }
    let rb = r3_owner();
    if r3_wq_end == 0 {
        let d = r3_bk_depth(rb);
        if d < 1 {
            d = 1;
        }
        if d > 5 {
            d = 5;
        }
        r3_wq_dp = d;
        r3_wq_end = 1 << (4 * d);
        r3_wq_cur = 0;
    }
    let dp = r3_wq_dp & 7;
    if dp == 0 || dp > 5 {
        return r3_halt(R3_HALT);
    }
    // the next prefix whose first nibble is this worker's
    let p = r3_wq_cur;
    let sh = (4 * dp - 4) & 31;
    let top = p >> sh;
    let t = top;
    while t < 16 && r3_wof(t) != r3_w fuel 16 {
        t = t + 1;
    }
    if t != top {
        p = t << sh;
    }
    if p < r3_wq_end {
        r3_kw[0] = p << (64 - 4 * dp);
        r3_kw[1] = 0;
        r3_kw[2] = 0;
        r3_kw[3] = 0;
        r3_get(rb);
        r3_wq_cur = p + 1;
        r3_wq_steps = wadd(r3_wq_steps, 1);
        if (r3_wq_steps % R3_WG) == 0 {
            r3_warm_hash(rb);
        }
        return 1;
    }
    r3_warm_hash(rb);
    r3_wq_i = q + 1;
    r3_wq_end = 0;
    return r3_warm_did(1);
}

// One more warm-up done (this worker): its warm-ups-done word, woken for
// r3_warm_wait, which sleeps on it. Returns r.
@total fn r3_warm_did(r: u64) -> u64 {
    r3_wq_done = wadd(r3_wq_done, 1);
    r3_shw(1024 * (r3_w & 15) + 640, r3_wq_done);
    r3s_wake(mpt_sl(r3_sh(), R3_SHB, 1024 * (r3_w & 15) + 640, 8));
    return r;
}

// Every worker reveals and hashes owner's storage trie (32 bytes, hashed)
// in its idle time (none inline: the inline engine has no idle time).
@span(owner, 32) fn r3_warm(p: R3Prod, owner: u64) -> u64 {
    if r3_inline == 1 {
        return 0;
    }
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let at = r3_slot_at(w);
        let sh = r3_sh();
        pf_w64(sh, R3_SHB, at, R3Rec.Warm);
        r3_cp32(mpt_sl(sh, R3_SHB, at + 16, 32), owner);
        r3_publish(w, 1);
        r3s_wake(mpt_sl(r3_sh(), R3_SHB, 1024 * w, 8));
        w = w + 1;
    }
    r3_wq_post = wadd(r3_wq_post, 1);
    return 0;
}

var r3_wq_post: u64;       // warm-ups posted since the workers started

// Waits at most ms for every warm-up posted (r3_warm_done): 1 done, 0 not
// yet. It sleeps on the warm-ups-done word of the first worker not done,
// at the value it read (the worker wakes it when it finishes one).
@total fn r3_warm_wait(ms: Millis) -> u64 {
    if r3_inline == 1 {
        return 1;
    }
    let t0 = r3s_now();
    let w = 0;
    let it = 0;
    while w < r3_r && w < R3_WMAX && it < 100000000 fuel 100000000 {
        it = it + 1;
        let d = r3_shr(1024 * w + 640);
        if d >= r3_wq_post {
            w = w + 1;
        } else {
            if wsub(r3s_now(), t0) > wmul(ms, 1000000) {
                return 0;
            }
            r3s_wait(mpt_sl(r3_sh(), R3_SHB, 1024 * w + 640, 8), d, 1000000);
        }
    }
    return r3_warm_done();
}

// 1 when every worker finished every warm-up posted since they started.
@total fn r3_warm_done() -> u64 {
    if r3_inline == 1 {
        return 1;
    }
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        if r3_shr(1024 * w + 640) < r3_wq_post {
            return 0;
        }
        w = w + 1;
    }
    return 1;
}

// Block bn's writes end (blocks close in order, from any first number).
@run @refines(r3k_ref_step, r3k_abs) @total fn r3_close(p: R3Prod, bn: R3Close) -> u64 {
    r3p_tc[bn & 63] = r3s_now();
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let at = r3_slot_at(w);
        pf_w64(r3_sh(), R3_SHB, at, R3Rec.Close);
        pf_w64(r3_sh(), R3_SHB, at + 8, bn);
        r3_publish(w, 1);
        r3s_wake(mpt_sl(r3_sh(), R3_SHB, 1024 * w, 8));
        w = w + 1;
    }
    if r3_inline == 1 {
        r3_isw = 1;
        let it = 0;
        while it < 1099511627776 fuel 1099511627776 {
            it = it + 1;
            let r = r3_drain();
            if r != 0 {
                r3_isw = 0;
                return 0;
            }
        }
        r3_isw = 0;
    }
    return 0;
}

// 1 when root bn is made (r3_root(bn) would not wait), else 0.
@total fn r3_ready(bn: R3Close) -> u64 {
    if r3_shr(320) >= wadd(bn, 1) {
        return 1;
    }
    return 0;
}

// The parent's root timings: r3_close's time per close (by bn % 64), and
// since the last stats line the roots taken, the ns r3_root waited and the
// ns from each close to its root's return. r3_stat_every > 0 prints a line
// every that many roots (the caller's knob, TL_D3_R3_STATS in disk3): those
// plus every worker's counters' change (r3_wstat: phase 1, the barrier,
// phase 2, the account fold, applying, hash-ahead passes, CPU, records),
// summed over the workers and the largest one's, in ms (records as counts).
var r3p_tc: [u64; 64];
var r3p_n: u64;
var r3p_wait: u64;
var r3p_lat: u64;
var r3p_last: [u64; 256];
var r3_stat_every: u64;

@total fn r3p_line() -> u64 {
    put('r'); put('3'); put(':'); put(' ');
    put_num(r3p_n);
    put(' '); put('w'); put('='); put_num(r3p_wait / 1000000);
    put(' '); put('l'); put('='); put_num(r3p_lat / 1000000);
    let i = 0;
    while i < 8 fuel 8 {
        let k = i;
        if i == 5 {
            k = 9;
        } else if i == 6 {
            k = 10;
        } else if i == 7 {
            k = 15;
        }
        let sum = 0;
        let mx = 0;
        let w = 0;
        while w < r3_r && w < 16 fuel 16 {
            let v = r3_wstat(w, k);
            let d = wsub(v, r3p_last[(w << 4) + k]);
            r3p_last[(w << 4) + k] = v;
            sum = wadd(sum, d);
            if d > mx {
                mx = d;
            }
            w = w + 1;
        }
        if k != 15 {
            sum = sum / 1000000;
            mx = mx / 1000000;
        }
        put(' '); put('k'); put_num(k); put('=');
        put_num(sum); put('/'); put_num(mx);
        i = i + 1;
    }
    put(10);
    flush();
    r3p_n = 0;
    r3p_wait = 0;
    r3p_lat = 0;
    return 0;
}

// Root of block bn into out (32 bytes): 0, or an error (a worker's).
@run @refines(r3k_ref_step, r3k_abs) @span(out, 32) fn r3_root(bn: R3Close, out: u64) -> u64 {
    let t0 = r3s_now();
    let e = r3_wait_p3(wadd(bn, 1));
    if e != 0 {
        return e;
    }
    let t1 = r3s_now();
    r3p_wait = wadd(r3p_wait, wsub(t1, t0));
    r3p_lat = wadd(r3p_lat, wsub(t1, r3p_tc[bn & 63]));
    r3p_n = wadd(r3p_n, 1);
    if r3_stat_every > 0 && r3p_n >= r3_stat_every {
        r3p_line();
    }
    let ro = R3_OOFF + 64 * (bn % 64);
    if r3_shr(ro) != wadd(bn, 1) {
        return R3Err.Seq;
    }
    rlp_copy_from(out, 32, 0, r3_sh(), R3_SHB, ro + 8, 32);
    return 0;
}

@total fn r3_wait_p3(v: u64) -> u64 {
    let it = 0;
    // the futex sleeps on the value the check read (r3_wait_all)
    let cur = r3_shr(320);
    while cur < v && it < 1099511627776 fuel 1099511627776 {
        let w = 0;
        while w < r3_r && w < R3_WMAX fuel 16 {
            let e = r3_shr(1024 * w + 384);
            if e != 0 {
                return e;
            }
            w = w + 1;
        }
        it = it + 1;
        if it > r3_spin {
            r3s_wait(mpt_sl(r3_sh(), R3_SHB, 320, 8), cur, 200000);
            if r3_inline == 0 && it % 64 == 0 {
                let x = 0;
                while x < r3_r && x < R3_WMAX fuel 16 {
                    if r3_wdead(x) == 1 {
                        return R3Err.Dead;
                    }
                    x = x + 1;
                }
            }
        }
        cur = r3_shr(320);
    }
    return 0;
}

// Worker w's stat k (ns in apply / phase1 / barrier / phase2 / root, hashes,
// reveals, live units, closes, mid-block flush ns, process CPU ns at the
// last close, branches deferred by hash-ahead passes); k 16: write-set
// entries it skipped by kind (not a slot) in the WSRs it finished; k 17..21:
// its live nodes by kind at the last close (leaves, branches, stubs, long
// leaves, root blocks), k 22 its lazy children.
@total fn r3_wstat(w: u64, k: u64) -> u64 {
    if w >= R3_WMAX || k > 25 {
        return 0;
    }
    if k == 23 {
        return r3_shr(1024 * w + R3_C_FOOT);
    }
    if k == 24 {
        return r3_shr(1024 * w + R3_C_EVN);
    }
    if k == 25 {
        return r3_shr(1024 * w + R3_C_EVF);
    }
    if k > 16 {
        return r3_shr(1024 * w + 576 + ((k - 16) << 3));
    }
    if k == 16 {
        return r3_shr(1024 * w + 712);
    }
    return r3_shr(1024 * w + 448 + (k << 3));
}

// Kill every worker (after an error).
@total fn r3_kill_all(p: R3Prod) -> u64 {
    if r3_inline == 1 {
        return 0;
    }
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        if r3_remote == 1 {
            // another process's children: it reaps them
            let pid = r3_shr(1024 * w + R3_C_PID);
            if pid != 0 {
                r3s_kill(pid, 9);
            }
        } else {
            r3s_kill(r3_pid[w], 9);
            r3s_reap(r3_pid[w], 0);
        }
        w = w + 1;
    }
    r3_started = 0;
    r3_prod_set(0);
    return 0;
}

// Stop the workers and reap them.
@total fn r3_stop(p: R3Prod) -> u64 {
    if r3_started == 0 || r3_inline == 1 {
        return 0;
    }
    let w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        let at = r3_slot_at(w);
        pf_w64(r3_sh(), R3_SHB, at, R3Rec.Stop);
        r3_publish(w, 1);
        r3s_wake(mpt_sl(r3_sh(), R3_SHB, 1024 * w, 8));
        w = w + 1;
    }
    w = 0;
    while w < r3_r && w < R3_WMAX fuel 16 {
        // until the worker left on the STOP (or is gone), at most about
        // 10 s, then killed: a worker waiting on one that died (a halt)
        // never reads its STOP
        let t = 0;
        while r3_wdead(w) == 0 && t < 10000 fuel 10000 {
            r3s_wait(mpt_sl(r3_sh(), R3_SHB, 1024 * w + R3_C_GONE, 8), 0, 1000000);
            t = t + 1;
        }
        if r3_wdead(w) == 0 {
            if r3_remote == 1 {
                // another process's worker
                r3s_kill(r3_shr(1024 * w + R3_C_PID), 9);
            } else if r3_pid[w] != 0 {
                r3s_kill(r3_pid[w], 9);
                r3s_reap(r3_pid[w], 0);
            }
        }
        w = w + 1;
    }
    r3_started = 0;
    r3_prod_set(0);
    return 0;
}

// A worker, first thing after its fork: onto the pool's CPUs (lib/
// layout.tl), off the cores of the leader and admission when they hold
// cores of their own; with r3_onl, the leader's core too (it waits for the
// workers at the close).
fn r3_place() -> u64 {
    if r3_onl == 1 {
        return ly_child_l();
    }
    return ly_child();
}
unitless r3_config_hot.off "a switch (1: hot-leaf deferral off), not an offset";
unitless r3_shr.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless r3_shw.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless r3_evict.view "the provider's own view token (disk3: a store generation; the test driver: a slot index), not a quantity";
