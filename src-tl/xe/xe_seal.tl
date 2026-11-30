// xe_seal.tl: the sealer core's roots for an xe block: its transactions
// root, receipts root and logs bloom (docs/ENGINE.md section 3, "sealer:
// receipts root, tx root"), byte-identical to the node's: node/propose.tl
// pr_root (the transactions root), node/import.tl imp_rq_roots and
// imp_receipt_enc (the receipts root and bloom) over the logs
// node/handler.tl hd_logs_build lists. Prefix xsl_. Build after rt.tl,
// crypto/keccak.tl, crypto/keccak_f.tl, rlp.tl, store/mpt.tl and
// xe/xe_rec.tl (src-tl/xe/xe.files lists it after the node); call
// keccak_use_jit() once in the process first, as r3_start does, so
// keccak256_many hashes 8 messages a pass.
//
// Ordered tries. Both roots are Ethereum's ordered trie: entry k under the
// key rlp(k). rlp(k) is the byte k for 1 <= k < 128, 0x80 for k = 0, 0x81 k
// below 256, 0x82 and two bytes below 2^16, 0x83 and three bytes below 2^24
// (XSL_MAXN keeps n under that). In byte order the keys are 1..127, then 0,
// then 128..n-1 (xsl_idx maps a sorted position to its entry), and no key
// is a prefix of another (RLP is prefix-free), so every key ends at a leaf
// and no branch holds a value. The key set, and so the trie's shape, is a
// function of n alone: xsl_shape(n) lays the nodes out top-down, breadth
// first (a branch's children are contiguous, in nibble order, one level
// down), without a general MPT or a key insertion per entry, and keeps the
// layout for the next block of the same n. xsl_hash then encodes and hashes
// the levels bottom-up, a level at a time in batches through keccak256_many:
// a node's children are always on the level below, so their references are
// final when it is encoded. A node whose RLP is under 32 bytes is inlined in
// its parent (its RLP is its reference); the root is hashed whatever its
// length, and an empty trie's root is keccak256(0x80).
//
// The hot shape's receipt (node/handler_ft.tl's lanes: a 0x76 transaction
// on an expiring nonce whose one call is transfer(to, amount) on a TIP-20
// token, its fee paid by the sender in the fee token):
//   0x76 || rlp([status, cumulative gas, bloom, logs])
// status 1 when the call succeeded, else 0 (0x80); the logs, in order:
//   1. Transfer(sender, to, amount) by the token (handler_ft.tl
//      hd_ftt_call's hd_lg_add: topics the Transfer topic, the sender's and
//      the recipient's words; data the amount, 32 bytes), only when the
//      call succeeded: a revert drops the call's logs;
//   2. Transfer(sender, fee manager 0xfeec.., actual fee) by the fee token
//      (handler.tl hd_logs_build, armed by hd_ftf_post or hd_fee_post when
//      the fee collected, gas limit x price, is nonzero), after the call's
//      logs, its data the actual fee ceil(gas used x price / 1e12)
//      (handler.tl hd_spend). Gas used is never zero, so the actual fee is
//      zero only at a zero price, where nothing was collected and there is
//      no fee log: a fee of 0 here means no fee log.
// transferWithMemo(to, amount, memo) (the record's kind XR_K_MEMO; its
// memo the 32 bytes at the calldata's offset + 68 in the raw bytes) adds,
// after the token's Transfer and only when the call succeeded,
//   1b. TransferWithMemo(sender, to, amount, memo) by the token
//      (node/pc_tip20.tl np_t20_xfer_tail's np_t20_ev_memo: topics the
//      TransferWithMemo topic, the sender's and the recipient's words and
//      the memo; data the amount): 190 bytes (0xf8 0xbc ..).
// The hot shape has no virtual (TIP-1022) recipient and no receive-policy
// guard (handler_ft.tl hd_ftt_call), so no forwarding Transfer follows.
// Each other log is rlp([address, [3 topics], data]), 157 bytes (0xf8 0x9b ..).
// The bloom has each log's address's and topics' three bits (import.tl
// imp_bloom_add: 11-bit indices from the first six bytes of keccak256 of
// the 20 or 32 bytes). The fee token's and the fee manager's bits and the
// Transfer topic's are worked out once (xsl_init); an address's bits as a
// log address and as a topic word are kept in xsl_bc, so a block hashes
// only the addresses it has not seen, 8 at a time (xsl_bpre).
//
// Two cores (xsl_start): a helper process forked once computes the
// transactions trie while xsl_block's caller computes the receipts trie,
// so a block costs the larger of the two rather than their sum. The
// helper reads the raw transactions through the same addresses, so they
// must lie in shared mappings made before xsl_start (admission's raw
// arena in xe), unchanged until xsl_block returns. The two processes meet
// on a shared control page: the caller copies the block's (address,
// length) pairs there and posts the block's sequence number; the helper
// answers with the root and the sequence number (futex wakes both ways).
// Without xsl_start, xsl_block computes both tries itself.
//
// Budgets: each hot function carries @insns(N), N its static bound today
// (tl0c/cost.tl: its longest path in x86-64 instructions, callees
// included), and a comment with its target (est.), its share of the cost
// model's 800 instructions a transaction for both roots and the bloom
// (docs/ENGINE.md section 4), keccak priced apart: a 32-byte keccak256 is
// assumed at 350 (xsl_k32's @cost), keccak256_many's batches are outside
// every budget. The gap between bound and target is the work left.
//
// Use: xsl_init(fee token) once; per block, for each transaction k < n,
// xsl_put or xsl_put_xr (the hot shape: its raw bytes, its record (XR),
// status, gas used, fee)
// or xsl_put_gen (any other: its raw bytes and its receipt's bytes, gas used
// and bloom), then xsl_block(n, out). xsl_val and xsl_root are the ordered
// trie alone over (address, length) values; xsl_mpt_root is xsl_root over
// store/mpt.tl's entries since a mark when their keys are 0..n-1 in order
// (the node's receipts trie: xe_pipe.tl xe_rroot).

@deterministic;

const XSL_HALT = 94;
const XSL_MAXN = 131072;          // entries a trie, at most (2^17)
const XSL_MAXND = 393216;         // nodes: n leaves, at most n - 1 branches and n - 1 extensions
const XSL_RE = 48;                // a node's reference slot: its length @0, its bytes @8 (33 at most)
const XSL_REB = 18874368;         // XSL_MAXND * XSL_RE
const XSL_SB = 4194304;           // the encoding scratch
const XSL_SBT = 4194368;          // XSL_SB and 64 bytes of slack (an inline node's 32-byte copy)
const XSL_VMAX = 1048576;         // a value's bytes, at most
const XSL_HB = 4096;              // messages a hash batch, at most
const XSL_NLEV = 40;              // levels, at most (each at most two per key nibble)

// A hot receipt's inputs come from the transaction's decoded record (XR,
// xe/xe_rec.tl, linked first): the amount (XR_AMT, u128 as two
// little-endian words) and the sender's, the recipient's and the token's
// 20 bytes (XR_SENDER, XR_TO, XR_TOKEN).

const XSL_LOG = 157;              // one hot log: 0xf8 0x9b, then 155 bytes
const XSL_MLOG = 190;             // a TransferWithMemo log: 0xf8 0xbc, then 188 bytes

// The record's hot kind and calldata offset are in its flags (xr_flags,
// xe/xe_rec.tl XR_K_SHIFT, XR_K_TRANSFER, XR_K_MEMO, XR_CD_SHIFT).
const XSL_BCN = 65536;            // xsl_bc entries
const XSL_BCW = 327680;           // XSL_BCN * 5 words
const XSL_JN = 1024;              // addresses a hash batch (two messages each)
const XSL_JB = 65536;             // XSL_JN * 64

const XSL_E_N = 1;                // n is above XSL_MAXN
const XSL_E_PUT = 2;              // a put was refused: an index past XSL_MAXN, an empty or too long value, a status not 0 or 1, gas used of 2^32 or more
const XSL_E_INIT = 3;             // xsl_init has not run

// ---- the shape ----
var xsl_nk: [u64; XSL_MAXND];     // kind (0 leaf, 1 branch, 2 extension) | depth << 8 | nibbles << 16 (extension) | child mask << 32 (branch)
var xsl_nr: [u64; XSL_MAXND];     // lo | hi << 32: the node's keys are the sorted positions [lo, hi)
var xsl_nc: [u64; XSL_MAXND];     // a branch's first child (the others follow it), an extension's child, a leaf's entry
var xsl_nh: [u64; XSL_MAXND];     // a leaf's path as an RLP string (xsl_hpw)
var xsl_lev: [u64; XSL_NLEV];     // level l is the nodes [xsl_lev[l], xsl_lev[l + 1])
var xsl_nlev: u64;
var xsl_sn: u64;                  // the n of the layout above (0: none)

// ---- hashing ----
var xsl_ref: [u8; XSL_REB];       // node x's reference at XSL_RE * x
var xsl_sb: [u8; XSL_SBT];
var xsl_hs: [u64; XSL_HB];
var xsl_hl: [u64; XSL_HB];
var xsl_hd: [u64; XSL_HB];
var xsl_e80: [u8; 8];             // 0x80, the empty trie's encoding
var xsl_eroot: [u8; 32];          // its root

// ---- per-transaction inputs (the caller's, by xsl_put, xsl_put_gen, xsl_val) ----
var xsl_tp: [u64; XSL_MAXN];      // raw transaction k (value k of xsl_root): its address
var xsl_tl: [u64; XSL_MAXN];      // and length
var xsl_qp: [u64; XSL_MAXN];      // xsl_put_gen's receipt bytes: address
var xsl_ql: [u64; XSL_MAXN];      // and length (0: a hot receipt)
var xsl_rp: [u64; XSL_MAXN];      // xsl_put's record (XR_SZ bytes)
var xsl_rs: [u64; XSL_MAXN];      // status | gas used << 8
var xsl_rf: [u64; XSL_MAXN];      // the fee (token units)
var xsl_mo: [u64; XSL_MAXN];      // a memo's offset in raw transaction k (0: a transfer, no memo)
var xsl_bad: u64;                 // a put was refused since the last xsl_block
var xsl_gbl: [u8; 256];           // xsl_put_gen's blooms, ORed

// ---- per-block state (xsl_prep) ----
var xsl_cum: [u64; XSL_MAXN];     // cumulative gas after transaction k
var xsl_mt: [u64; XSL_MAXN];      // hot receipt k's token bits (as a log address)
var xsl_ms: [u64; XSL_MAXN];      // its sender's bits (as a topic word)
unitless xsl_ms "a hot receipt's sender bloom bits (the topic word's bit positions), not milliseconds";
var xsl_mr: [u64; XSL_MAXN];      // its recipient's bits (as a topic word)
var xsl_mm: [u64; XSL_MAXN];      // its memo's bits (a successful memo transfer's)
var xsl_mk: [u64; XSL_HB];        // a memo batch's transactions
var xsl_md: [u8; 131072];         // and their digests (XSL_HB x 32)
var xsl_bl: [u8; 256];            // the block's bloom

// ---- bloom constants and the address cache ----
var xsl_topic: [u8; 32];          // Transfer(address,address,uint256)
var xsl_ftok: [u8; 32];           // the fee token (20 bytes)
var xsl_fm: [u8; 32];             // the fee manager 0xfeec.. (20 bytes)
var xsl_m_t: u64;                 // the Transfer topic's bits
var xsl_m_ft: u64;                // the fee token's (as a log address)
var xsl_m_fm: u64;                // the fee manager's (as a topic word)
var xsl_mtopic: [u8; 32];         // TransferWithMemo(address,address,uint256,bytes32)
var xsl_m_mt: u64;                // its bits
var xsl_bc: [u64; XSL_BCW];       // XSL_BCN entries of 5 words: the address's words @0, @8, @12 (bytes 12..20), its bits as an address, as a topic word (0: not yet)
var xsl_jb: [u8; XSL_JB];         // XSL_JN jobs: the address @64 j, its word @64 j + 32
var xsl_jd: [u8; XSL_JB];         // their digests, at the same offsets
var xsl_je: [u64; XSL_JN];        // job j's xsl_bc entry
@range(1024) var xsl_jn: u64;
var xsl_pad: [u8; 32];
var xsl_dg: [u8; 64];
var xsl_ready: u64;

// ---- the helper (xsl_start) ----
// The shared region: the control words, each on its own line, then the
// block's raw transaction addresses (XSL_S_TP) and lengths (XSL_S_TL).
const XSL_SH = 4194304;
const XSL_S_REQ = 0;              // the caller's request: the block's sequence number (XSL_STOP: exit)
const XSL_S_DONE = 64;            // the helper's answer: the sequence number it finished
const XSL_S_N = 128;              // the block's transactions
const XSL_S_ERR = 192;            // xsl_root's result
const XSL_S_ROOT = 256;           // the transactions root (32 bytes)
const XSL_S_TP = 4096;
const XSL_S_TL = 1052672;         // XSL_S_TP + 8 * XSL_MAXN
const XSL_STOP = 4294967295;
const XSL_E_HELPER = 4;           // the helper died: the caller computed the root itself
var xsl_sh: u64;                  // the shared region (0: no helper)
var xsl_hpid: u64;
var xsl_seq: u64;
var xsl_hroot: [u8; 32];

// ---- small helpers ----

@halts("halt primitive: stops the process") fn xsl_halt() -> ! {
    exit(XSL_HALT);
    return 0;
}

// v's bytes reversed (a little-endian word stored big-endian).
@total fn xsl_bswap(v: u64) -> u64 {
    let a = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    let b = ((a & 0x0000ffff0000ffff) << 16) | ((a >> 16) & 0x0000ffff0000ffff);
    return (b << 32) | (b >> 32);
}

@total @span(d, 20, s, 20) fn xsl_cp20(d: u64, s: u64) -> u64 {
    let a = load64(s);
    let b = load64(s + 8);
    let c = load64(s + 12);
    store64(d, a);
    store64(d + 8, b);
    store64(d + 12, c);
    return 0;
}

@total @span(d, 32, s, 32) fn xsl_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

// The address a20 as a 32-byte word at d (12 zero bytes, then its 20).
@total @span(d, 32, a, 20) fn xsl_word(d: u64, a: u64) -> u64 {
    store64(d, 0);
    store64(d + 4, 0);
    xsl_cp20(d + 12, a);
    return 0;
}

// The three bloom indices of keccak digest h, packed 11 bits each, with the
// item's length n above them (nonzero: a filled entry).
@total @span(h, 32) @pre(n <= 32) fn xsl_pack(h: u64, n: u64) -> u64 {
    let b0 = ((load8(h) << 8) | load8(h + 1)) & 2047;
    let b1 = ((load8(h + 2) << 8) | load8(h + 3)) & 2047;
    let b2 = ((load8(h + 4) << 8) | load8(h + 5)) & 2047;
    return (n << 33) | b0 | (b1 << 11) | (b2 << 22);
}

// Sets the three bits packed in m in the bloom bl (import.tl
// imp_bloom_bits: bit b is byte 255 - b / 8, bit b % 8).
// Budget: the static bound today; target 15 (est.): three bit sets: shifts,
// masks, three byte read-modify-writes.
@insns(108) @total @span(bl, 256) fn xsl_bits(bl: u64, m: u64) -> u64 {
    let b0 = m & 2047;
    let b1 = (m >> 11) & 2047;
    let b2 = (m >> 22) & 2047;
    // shifts and masks, not / 8 and % 8: tl0c emits a division for those
    let o0 = 255 - (b0 >> 3);
    let o1 = 255 - (b1 >> 3);
    let o2 = 255 - (b2 >> 3);
    store8(bl + o0, load8(bl + o0) | (1 << (b0 & 7)));
    store8(bl + o1, load8(bl + o1) | (1 << (b1 & 7)));
    store8(bl + o2, load8(bl + o2) | (1 << (b2 & 7)));
    return 0;
}

@total @span(bl, 256) fn xsl_bzero(bl: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store64(bl + 8 * i, 0);
        i = i + 1;
    }
    return 0;
}

// d |= s, 256 bytes.
@total @span(d, 256, s, 256) fn xsl_bor(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store64(d + 8 * i, load64(d + 8 * i) | load64(s + 8 * i));
        i = i + 1;
    }
    return 0;
}

// keccak256 of the n <= 32 bytes at a into h: one absorbed block, one
// Keccak-f[1600] permutation. keccak256 runs crypto/keccak_jit.tl's
// generated code through call2, which tl0c's count cannot follow, so its
// price is assumed (the cost model's 350 instructions a call).
@cost(350, "keccak256 of at most 32 bytes: one block, one Keccak-f[1600] permutation in keccak_jit's generated AVX-512 code, reached through call2") @span(a, n, h, 32) @pre(n <= 32) fn xsl_k32(a: u64, n: u64, h: u64) -> u64 {
    keccak256(a, n, h);
    return 0;
}

// The bits of the n (20 or 32) bytes at a, hashed now.
@span(a, n) @pre(n <= 32) fn xsl_bits1(a: u64, n: u64) -> u64 {
    let h = bufaddr(xsl_dg);
    xsl_k32(a, n, h);
    return xsl_pack(mpt_sl(h, 64, 0, 32), n);
}

// ---- the keys ----

// The entry at sorted position p of a trie of n entries: 1..127, then 0,
// then 128..n-1.
@total fn xsl_idx(n: u64, p: u64) -> u64 {
    let m = n;
    if m > 128 {
        m = 128;
    }
    if m == 0 {
        return p;
    }
    if p < m - 1 {
        return p + 1;
    }
    if p == m - 1 {
        return 0;
    }
    return p;
}

// rlp(i)'s bytes as a big-endian number, and its length in nibbles.
@total fn xsl_kv(i: u64) -> u64 {
    if i == 0 {
        return 0x80;
    }
    if i < 128 {
        return i;
    }
    if i < 256 {
        return 0x8100 | i;
    }
    if i < 65536 {
        return 0x820000 | i;
    }
    return 0x83000000 | (i & 0xffffff);
}

@total fn xsl_kl(i: u64) -> u64 {
    if i < 128 {
        return 2;
    }
    if i < 256 {
        return 4;
    }
    if i < 65536 {
        return 6;
    }
    return 8;
}

// Nibble d of rlp(i) (16 past its end).
@total fn xsl_nib(i: u64, d: u64) -> u64 {
    let l = xsl_kl(i);
    if d >= l {
        return 16;
    }
    return (xsl_kv(i) >> (4 * (wsub(wsub(l, 1), d) & 7))) & 15;
}

// The nibbles rlp(a) and rlp(b) share, given they share the first d.
@total fn xsl_lcp(a: u64, b: u64, d: u64) -> u64 {
    let m = xsl_kl(a);
    let mb = xsl_kl(b);
    if mb < m {
        m = mb;
    }
    let j = d;
    while j < m fuel 8 {
        if xsl_nib(a, j) != xsl_nib(b, j) {
            break;
        }
        j = j + 1;
    }
    return j;
}

// ---- the shape ----

// Node cnt: the sorted positions [lo, hi) at depth d, its kind set when
// xsl_shape reaches it; returns cnt + 1.
@halts("unreviewed") fn xsl_add(cnt: u64, lo: u64, hi: u64, d: u64) -> u64 {
    if cnt >= XSL_MAXND {
        return xsl_halt();
    }
    xsl_nk[cnt] = d << 8;
    xsl_nr[cnt] = lo | (hi << 32);
    xsl_nc[cnt] = 0;
    return cnt + 1;
}

// Lays out the trie of the keys rlp(0..n-1), breadth first from the root
// (node 0), unless the layout already is n's: 0, or XSL_E_N. A node of one
// key is its leaf; a node whose keys share more nibbles than its depth is
// an extension over a branch at their common prefix; else a branch with a
// child for each nibble its keys have at its depth. Positions are sorted,
// so a node's keys are a range, their common prefix is its first and last
// key's, and a branch's children split it in order.
fn xsl_shape(n: u64) -> u64 {
    if n == xsl_sn {
        return 0;
    }
    if n == 0 || n > XSL_MAXN {
        return XSL_E_N;
    }
    xsl_sn = 0;
    let cnt = xsl_add(0, 0, n, 0);
    xsl_lev[0] = 0;
    xsl_lev[1] = 1;
    let nl = 1;
    let q = 0;
    while q < cnt && q < XSL_MAXND fuel XSL_MAXND {
        let r = xsl_nr[q];
        let lo = r & 0xffffffff;
        let hi = r >> 32;
        let d = (xsl_nk[q] >> 8) & 255;
        if lo < hi && hi - lo > 1 && hi <= XSL_MAXN && d < 8 {
            let a = xsl_idx(n, lo);
            let l = xsl_lcp(a, xsl_idx(n, hi - 1), d);
            if l > d {
                xsl_nk[q] = 2 | (d << 8) | ((l - d) << 16);
                xsl_nc[q] = cnt;
                cnt = xsl_add(cnt, lo, hi, l);
            } else {
                let first = cnt;
                let mask = 0;
                let s = lo;
                let cur = xsl_nib(a, d);
                let p = lo + 1;
                while p < hi fuel XSL_MAXN {
                    let c = xsl_nib(xsl_idx(n, p), d);
                    if c != cur {
                        cnt = xsl_add(cnt, s, p, d + 1);
                        mask = mask | (1 << (cur & 15));
                        s = p;
                        cur = c;
                    }
                    p = p + 1;
                }
                cnt = xsl_add(cnt, s, hi, d + 1);
                mask = mask | (1 << (cur & 15));
                xsl_nk[q] = 1 | (d << 8) | (mask << 32);
                xsl_nc[q] = first;
            }
        }
        q = q + 1;
        if nl < XSL_NLEV && q == xsl_lev[nl] && cnt > q {
            if nl >= XSL_NLEV - 2 {
                return xsl_halt();
            }
            nl = nl + 1;
            xsl_lev[nl] = cnt;
        }
    }
    // each leaf's entry and path, once per layout
    let x = 0;
    while x < cnt && x < XSL_MAXND fuel XSL_MAXND {
        let w = xsl_nk[x];
        if (w & 255) == 0 {
            let i = xsl_idx(n, xsl_nr[x] & 0xffffffff);
            let kl = xsl_kl(i);
            let d = (w >> 8) & 255;
            if d > kl {
                return xsl_halt();
            }
            xsl_nc[x] = i;
            xsl_nh[x] = xsl_hpw(i, d, kl - d, 2);
        }
        x = x + 1;
    }
    xsl_nlev = nl;
    xsl_sn = n;
    return 0;
}

// The hex-prefix path of rlp(i)'s nibbles d .. d + r as an RLP string,
// flag 2 for a leaf or 0 for an extension: its bytes packed little-endian
// (the first in the low byte), their count (at most 6) in the top byte.
@total @pre(r <= 8 && flag <= 2) fn xsl_hpw(i: u64, d: u64, r: u64, flag: u64) -> u64 {
    let hb = 1 + r / 2;
    let v = 0;
    let n = 0;
    if hb > 1 {
        v = 0x80 + hb;
        n = 1;
    }
    let j = d;
    let first = flag << 4;
    if r % 2 == 1 {
        first = first | 0x10 | (xsl_nib(i, d) & 15);
        j = wadd(d, 1);
    }
    v = v | (first << (8 * n));
    n = n + 1;
    let k = 1;
    while k < hb fuel 5 {
        let byte = ((xsl_nib(i, j) & 15) << 4) | (xsl_nib(i, wadd(j, 1)) & 15);
        v = v | (byte << (8 * (n & 7)));
        j = wadd(j, 2);
        n = n + 1;
        k = k + 1;
    }
    return v | ((n & 7) << 56);
}

// An RLP header (base 0x80 a string, 0xc0 a list) for a payload of len
// bytes (below 2^24): its bytes packed as xsl_hpw's, their count (1 to 4)
// in the top byte.
@halts("unreviewed") fn xsl_hw(base: u64, len: Len) -> u64 {
    if len <= 55 {
        return ((base + len) & 255) | (1 << 56);
    }
    if len >= 16777216 {
        return xsl_halt();
    }
    let n = xsl_blen(len);
    if n == 0 || n > 3 {
        return xsl_halt();
    }
    return ((base + 55 + n) & 255) | ((xsl_bswap(len) >> (8 * (8 - n))) << 8) | ((n + 1) << 56);
}

// ---- the values ----

// Value k of trie t (0: the raw transactions, 1: the receipts) comes from
// the caller's bytes (xsl_tsrc, xsl_qsrc) or is a hot receipt (xsl_rput).
@trusted("xsl_tp[k] is the address of xsl_tl[k] readable bytes: xsl_val, xsl_put and xsl_put_gen's contract with their caller, which keeps them mapped and unchanged until xsl_root or xsl_block returns; k < XSL_MAXN and l == xsl_tl[k] are checked (halts otherwise)") @span(return, l) fn xsl_tsrc(k: u64, l: u64) -> u64 {
    if k >= XSL_MAXN || l != xsl_tl[k] {
        return xsl_halt();
    }
    return xsl_tp[k];
}

@trusted("xsl_qp[k] is the address of xsl_ql[k] readable bytes: xsl_put_gen's contract with its caller, which keeps them mapped and unchanged until xsl_block returns; k < XSL_MAXN and l == xsl_ql[k] are checked (halts otherwise)") @span(return, l) fn xsl_qsrc(k: u64, l: u64) -> u64 {
    if k >= XSL_MAXN || l != xsl_ql[k] {
        return xsl_halt();
    }
    return xsl_qp[k];
}

@trusted("xsl_rp[k] is the address of an XR_SZ-byte record: xsl_put's contract with its caller, which keeps it mapped and unchanged until xsl_block returns; k < XSL_MAXN is checked (halts otherwise)") @span(return, XR_SZ) fn xsl_rec(k: u64) -> u64 {
    if k >= XSL_MAXN {
        return xsl_halt();
    }
    return xsl_rp[k];
}

// The bytes of v's big-endian form without leading zeros (1 for v < 256,
// zero included): a compare chain, where rlp_blen shifts in a loop.
@total fn xsl_blen(v: u64) -> u64 {
    if v < 0x100 {
        return 1;
    }
    if v < 0x10000 {
        return 2;
    }
    if v < 0x1000000 {
        return 3;
    }
    if v < 0x100000000 {
        return 4;
    }
    if v < 0x10000000000 {
        return 5;
    }
    if v < 0x1000000000000 {
        return 6;
    }
    if v < 0x100000000000000 {
        return 7;
    }
    return 8;
}

// rlp(v)'s length for the u64 v.
@total fn xsl_ulen(v: u64) -> u64 {
    if v < 128 {
        return 1;
    }
    return 1 + xsl_blen(v);
}

// Hot receipt k's length: 0x76, 0xf9 and two length bytes, then the
// payload: status, cumulative gas, the bloom (0xb9 0x01 0x00 and 256
// bytes), the log list.
@halts("unreviewed") fn xsl_rlen(k: u64) -> u64 {
    if k >= XSL_MAXN {
        return xsl_halt();
    }
    let lp = 0;
    if (xsl_rs[k] & 255) == 1 {
        lp = XSL_LOG;
        if xsl_mo[k] != 0 {
            lp = lp + XSL_MLOG;
        }
    }
    if xsl_rf[k] != 0 {
        lp = lp + XSL_LOG;
    }
    let lh = 1;
    if lp > 0 {
        lh = 2;
        if lp > 255 {
            lh = 3;
        }
    }
    return 4 + 1 + xsl_ulen(xsl_cum[k]) + 259 + lh + lp;
}

// Value i's length in trie t (at most XSL_VMAX: the puts refuse longer).
@halts("unreviewed") fn xsl_vlen(t: u64, i: u64) -> u64 {
    if i >= XSL_MAXN {
        return xsl_halt();
    }
    let v = 0;
    if t == 0 {
        v = xsl_tl[i];
    } else if xsl_ql[i] != 0 {
        v = xsl_ql[i];
    } else {
        v = xsl_rlen(i);
    }
    if v == 0 || v > XSL_VMAX {
        return xsl_halt();
    }
    return v;
}

// Value i's string header length in trie t (0: one byte below 0x80, its
// own encoding).
fn xsl_vhlen(t: u64, i: u64, vl: u64) -> u64 {
    if vl == 1 && i < XSL_MAXN {
        let b = 0x80;
        if t == 0 {
            b = load8(xsl_tsrc(i, 1));
        } else if xsl_ql[i] != 0 {
            b = load8(xsl_qsrc(i, 1));
        }
        if b < 0x80 {
            return 0;
        }
    }
    return rlp_hlen(vl);
}

// A log's first 124 bytes at d: its header h1 (0xf8, its length, then
// 0x94) and address a, its topic list's header h2 (0xf8, its length, then
// 0xa0) and first topic (the 32 bytes at tp), then a0, 12 zeros, t1 and
// a0, 12 zeros, t2 (two addresses as topic words). Overlapping word
// stores, each later one over the earlier one's spill.
@total @span(d, 124, a, 20, t1, 20, t2, 20, tp, 32) fn xsl_lhead(d: u64, a: u64, t1: u64, t2: u64, tp: u64, h1: u64, h2: u64) -> u64 {
    store64(d, h1);
    store64(d + 3, load64(a));
    store64(d + 11, load64(a + 8));
    store64(d + 15, load64(a + 12));
    store64(d + 23, h2);
    store64(d + 26, load64(tp));
    store64(d + 34, load64(tp + 8));
    store64(d + 42, load64(tp + 16));
    store64(d + 50, load64(tp + 24));
    store64(d + 58, 0xa0);
    store64(d + 63, 0);
    store64(d + 71, load64(t1));
    store64(d + 79, load64(t1 + 8));
    store64(d + 83, load64(t1 + 12));
    store64(d + 91, 0xa0);
    store64(d + 96, 0);
    store64(d + 104, load64(t2));
    store64(d + 112, load64(t2 + 8));
    store64(d + 116, load64(t2 + 12));
    return 0;
}

// A 32-byte amount hi << 64 | lo at d + 1 after its 0xa0 at d (big-endian).
@total @span(d, 33) fn xsl_amt(d: u64, hi: u64, lo: u64) -> u64 {
    store64(d, 0xa0);
    store64(d + 8, 0);
    store64(d + 9, 0);
    store64(d + 17, xsl_bswap(hi));
    store64(d + 25, xsl_bswap(lo));
    return 0;
}

// One hot log at d: rlp([a, [Transfer, t1's word, t2's word], amount]),
// the amount hi << 64 | lo (f8 9b 94 | a | f8 63 a0 | topic | a0, 12
// zeros, t1 | a0, 12 zeros, t2 | a0, the amount).
// Budget: the static bound today; target 45 (est.): a 157-byte log as 20
// word stores.
@insns(300) @total @span(d, XSL_LOG, a, 20, t1, 20, t2, 20) fn xsl_log(d: u64, a: u64, t1: u64, t2: u64, hi: u64, lo: u64) -> u64 {
    xsl_lhead(d, a, t1, t2, bufaddr(xsl_topic), 0x949bf8, 0xa063f8);
    xsl_amt(d + 124, hi, lo);
    return 0;
}

// A TransferWithMemo log at d: rlp([a, [TransferWithMemo, t1's word, t2's
// word, memo], amount]) (f8 bc 94 | a | f8 84 a0 | topic | a0, 12 zeros,
// t1 | a0, 12 zeros, t2 | a0, the memo | a0, the amount).
// Budget: the static bound today; target 50 (est.): a 190-byte log as 25
// word stores.
@insns(353) @total @span(d, XSL_MLOG, a, 20, t1, 20, t2, 20, memo, 32) fn xsl_mlog(d: u64, a: u64, t1: u64, t2: u64, memo: u64, hi: u64, lo: u64) -> u64 {
    xsl_lhead(d, a, t1, t2, bufaddr(xsl_mtopic), 0x94bcf8, 0xa084f8);
    store64(d + 124, 0xa0);
    store64(d + 125, load64(memo));
    store64(d + 133, load64(memo + 8));
    store64(d + 141, load64(memo + 16));
    store64(d + 149, load64(memo + 24));
    xsl_amt(d + 157, hi, lo);
    return 0;
}

// The bits of four items (xsl_bits) in bl.
@total @span(bl, 256) fn xsl_bits4(bl: u64, m0: u64, m1: u64, m2: u64, m3: u64) -> u64 {
    xsl_bits(bl, m0);
    xsl_bits(bl, m1);
    xsl_bits(bl, m2);
    xsl_bits(bl, m3);
    return 0;
}

// Hot receipt k (rl bytes: xsl_rlen) at b[off..off + rl) of the cap-byte
// span b, its bloom from xsl_prep's bits: rl.
// Budget: the static bound today; target 250 (est.): one hot receipt: its
// prefix, a 256-byte bloom with up to 14 items, two or three logs.
@insns(2954) @span(b, cap) fn xsl_rput(k: u64, b: u64, cap: u64, off: Off, rl: u64) -> u64 {
    if k >= XSL_MAXN || off > cap || rl > cap - off || rl < 266 || rl > 65535 {
        return xsl_halt();
    }
    let ok = (xsl_rs[k] & 255) == 1;
    let fee = xsl_rf[k];
    let cum = xsl_cum[k];
    let r = xsl_rec(k);
    // 0x76, 0xf9 and the payload's length, the status, the cumulative gas
    let pay = rl - 4;
    let st = 0x80;
    if ok {
        st = 1;
    }
    let h = mpt_sl(b, cap, off, 14);
    store64(h, 0x76 | (0xf9 << 8) | (((pay >> 8) & 255) << 16) | ((pay & 255) << 24) | (st << 32));
    let cl = 1;
    if cum == 0 {
        store8(h + 5, 0x80);
    } else if cum < 128 {
        store8(h + 5, cum);
    } else {
        let n = xsl_blen(cum);
        if n == 0 || n > 8 {
            return xsl_halt();
        }
        store8(h + 5, 0x80 + n);
        store64(h + 6, xsl_bswap(cum) >> (8 * (8 - n)));
        cl = 1 + n;
    }
    let o = off + 5 + cl;
    // the bloom
    let bh = mpt_sl(b, cap, o, 259);
    store8(bh, 0xb9);
    store8(bh + 1, 1);
    store8(bh + 2, 0);
    let bl = mpt_sl(bh, 259, 3, 256);
    xsl_bzero(bl);
    let lp = 0;
    let mo = xsl_mo[k];
    if ok {
        lp = XSL_LOG;
        xsl_bits4(bl, xsl_mt[k], xsl_m_t, xsl_ms[k], xsl_mr[k]);
        if mo != 0 {
            lp = lp + XSL_MLOG;
            xsl_bits(bl, xsl_m_mt);
            xsl_bits(bl, xsl_mm[k]);
        }
    }
    if fee != 0 {
        lp = lp + XSL_LOG;
        xsl_bits4(bl, xsl_m_ft, xsl_m_t, xsl_ms[k], xsl_m_fm);
    }
    o = o + 259;
    // the logs: the token's Transfer (and TransferWithMemo), then the fee's
    if lp == 0 {
        store8(mpt_sl(b, cap, o, 1), 0xc0);
        o = o + 1;
    } else {
        // 157 to 504 bytes of logs follow: 0xf8 and one length byte, or
        // 0xf9 and two
        let lh = mpt_sl(b, cap, o, 3);
        if lp < 256 {
            store8(lh, 0xf8);
            store8(lh + 1, lp);
            o = o + 2;
        } else {
            store8(lh, 0xf9);
            store8(lh + 1, (lp >> 8) & 255);
            store8(lh + 2, lp & 255);
            o = o + 3;
        }
    }
    if ok {
        let hi = load64(r + XR_AMT + 8);
        let lo = load64(r + XR_AMT);
        xsl_log(mpt_sl(b, cap, o, XSL_LOG), r + XR_TOKEN, r + XR_SENDER, r + XR_TO, hi, lo);
        o = o + XSL_LOG;
        if mo != 0 {
            let tl = xsl_tl[k];
            xsl_mlog(mpt_sl(b, cap, o, XSL_MLOG), r + XR_TOKEN, r + XR_SENDER, r + XR_TO, mpt_sl(xsl_tsrc(k, tl), tl, mo, 32), hi, lo);
            o = o + XSL_MLOG;
        }
    }
    if fee != 0 {
        xsl_log(mpt_sl(b, cap, o, XSL_LOG), bufaddr(xsl_ftok), r + XR_SENDER, bufaddr(xsl_fm), 0, fee);
        o = o + XSL_LOG;
    }
    if o != off + rl {
        return xsl_halt();
    }
    return rl;
}

// ---- encoding and hashing ----

// The length of the RLP string of a hex-prefix path of r nibbles.
@total fn xsl_hplen(r: u64) -> u64 {
    let hb = 1 + r / 2;
    if hb == 1 {
        return 1;
    }
    return hb + 1;
}

// Node x's reference length (1..33), once its level is hashed.
@halts("unreviewed") fn xsl_rl(x: u64) -> u64 {
    if x >= XSL_MAXND {
        return xsl_halt();
    }
    return xsl_ref[XSL_RE * x];
}

// The hex-prefix path of rlp(i)'s nibbles d .. d + r as an RLP string at
// b[off..], flag 2 for a leaf or 0 for an extension: its length.
@span(b, cap) @pre(r <= 8 && flag <= 2) fn xsl_hpput(b: u64, cap: u64, off: Off, i: u64, d: u64, r: u64, flag: u64) -> u64 {
    let hb = 1 + r / 2;
    let o = off;
    if hb > 1 {
        store8(mpt_sl(b, cap, o, 1), 0x80 + hb);
        o = wadd(o, 1);
    }
    let j = d;
    let first = flag << 4;
    if r % 2 == 1 {
        first = first | 0x10 | (xsl_nib(i, d) & 15);
        j = wadd(d, 1);
    }
    store8(mpt_sl(b, cap, o, 1), first);
    o = wadd(o, 1);
    let k = 1;
    while k < hb fuel 5 {
        store8(mpt_sl(b, cap, o, 1), ((xsl_nib(i, j) & 15) << 4) | (xsl_nib(i, wadd(j, 1)) & 15));
        j = wadd(j, 2);
        o = wadd(o, 1);
        k = k + 1;
    }
    return wsub(o, off);
}

// Node x's payload length (its RLP less the list header) in trie t.
fn xsl_plen(t: u64, x: u64) -> u64 {
    if x >= XSL_MAXND {
        return xsl_halt();
    }
    let w = xsl_nk[x];
    let kind = w & 255;
    let d = (w >> 8) & 255;
    if kind == 0 {
        let i = xsl_idx(xsl_sn, xsl_nr[x] & 0xffffffff);
        let kl = xsl_kl(i);
        if d > kl {
            return xsl_halt();
        }
        let vl = xsl_vlen(t, i);
        return xsl_hplen(kl - d) + xsl_vhlen(t, i, vl) + vl;
    }
    if kind == 2 {
        return xsl_hplen((w >> 16) & 15) + xsl_rl(xsl_nc[x]);
    }
    let mask = w >> 32;
    let j = xsl_nc[x];
    let p = 1;
    let c = 0;
    while c < 16 fuel 16 {
        if ((mask >> c) & 1) == 1 {
            p = wadd(p, xsl_rl(j));
            j = wadd(j, 1);
        } else {
            p = wadd(p, 1);
        }
        c = c + 1;
    }
    return p;
}

// Node x's reference bytes at b[off..]: their length.
// Five word copies of the slot's 40 bytes: the bytes past the reference
// land in what the caller writes next, or past the node (b is the scratch
// with its slack).
@span(b, cap) fn xsl_refput(b: u64, cap: u64, off: Off, x: u64) -> u64 {
    if x >= XSL_MAXND {
        return xsl_halt();
    }
    let l = xsl_rl(x);
    let s = mpt_sl(bufaddr(xsl_ref), XSL_REB, XSL_RE * x + 8, 40);
    let d = mpt_sl(b, cap, off, 40);
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    store64(d + 32, load64(s + 32));
    return l;
}

// Writes node x of trie t (payload p: xsl_plen) at the scratch's offset
// off: its RLP's length.
fn xsl_nput(t: u64, x: u64, off: Off, p: u64) -> u64 {
    if x >= XSL_MAXND {
        return xsl_halt();
    }
    let b = bufaddr(xsl_sb);
    let w = xsl_nk[x];
    let kind = w & 255;
    let d = (w >> 8) & 255;
    let o = wadd(off, rlp_put_hdr_s(b, XSL_SB, off, 0xc0, p));
    if kind == 0 {
        let i = xsl_idx(xsl_sn, xsl_nr[x] & 0xffffffff);
        let kl = xsl_kl(i);
        if d > kl {
            return xsl_halt();
        }
        if i >= XSL_MAXN {
            return xsl_halt();
        }
        o = wadd(o, xsl_hpput(b, XSL_SB, o, i, d, kl - d, 2));
        let vl = xsl_vlen(t, i);
        if t == 0 {
            o = wadd(o, rlp_put_bytes_s(b, XSL_SB, o, xsl_tsrc(i, vl), vl));
        } else if xsl_ql[i] != 0 {
            o = wadd(o, rlp_put_bytes_s(b, XSL_SB, o, xsl_qsrc(i, vl), vl));
        } else {
            o = wadd(o, rlp_put_hdr_s(b, XSL_SB, o, 0x80, vl));
            o = wadd(o, xsl_rput(i, b, XSL_SB, o, vl));
        }
    } else if kind == 2 {
        let e = (w >> 16) & 15;
        if e > 8 {
            return xsl_halt();
        }
        o = wadd(o, xsl_hpput(b, XSL_SB, o, xsl_idx(xsl_sn, xsl_nr[x] & 0xffffffff), d, e, 0));
        o = wadd(o, xsl_refput(b, XSL_SBT, o, xsl_nc[x]));
    } else {
        let mask = w >> 32;
        let j = xsl_nc[x];
        let c = 0;
        while c < 16 fuel 16 {
            if ((mask >> c) & 1) == 1 {
                o = wadd(o, xsl_refput(b, XSL_SBT, o, j));
                j = wadd(j, 1);
            } else {
                store8(mpt_sl(b, XSL_SB, o, 1), 0x80);
                o = wadd(o, 1);
            }
            c = c + 1;
        }
        store8(mpt_sl(b, XSL_SB, o, 1), 0x80);
        o = wadd(o, 1);
    }
    return wsub(o, off);
}

// Leaf x's list header, path (xsl_nh) and value header for a value of vl
// bytes (2 or more) at the scratch's offset o, as word stores, each over
// the previous one's spill: the leaf's RLP length (its value starts at
// o + length - vl), or 0 when it would end past the scratch.
// Budget: the static bound today; target 40 (est.): three header words.
@insns(406) fn xsl_lhdr(x: u64, o: u64, vl: u64) -> u64 {
    if x >= XSL_MAXND || o > XSL_SB || vl > XSL_VMAX || vl < 2 {
        return xsl_halt();
    }
    let hp = xsl_nh[x];
    let hpl = (hp >> 56) & 7;
    let vh = xsl_hw(0x80, vl);
    let vhl = (vh >> 56) & 7;
    let p = hpl + vhl + vl;
    let lh = xsl_hw(0xc0, p);
    let lhl = (lh >> 56) & 7;
    let len = lhl + p;
    if len > XSL_SB - o {
        return 0;
    }
    let w = mpt_sl(bufaddr(xsl_sb), XSL_SBT, o, 32);
    store64(w, lh & 0xffffffffffffff);
    store64(w + lhl, hp & 0xffffffffffffff);
    store64(w + lhl + hpl, vh & 0xffffffffffffff);
    return len;
}

// d[0..n) = s[0..n) (n <= XSL_VMAX): 32 bytes a step, then the last 32
// again (n >= 32), or byte by byte (n < 32). The regions do not overlap.
// Budget: the static bound today; target n / 8 + 20 (est.): a copy of n
// bytes; a 190-byte transfer about 45.
@insns(2228330) @span(d, n, s, n) @pre(n <= XSL_VMAX) fn xsl_vcopy(d: u64, s: u64, n: u64) -> u64 {
    if n < 32 {
        let j = 0;
        while j < n && j < 32 fuel 32 {
            store8(d + j, load8(s + j));
            j = j + 1;
        }
        return n;
    } else {
        let e = n - 32;
        let i = 0;
        while i < n && i < XSL_VMAX fuel 32768 {
            if n - i < 32 {
                break;
            }
            store64(d + i, load64(s + i));
            store64(d + i + 8, load64(s + i + 8));
            store64(d + i + 16, load64(s + i + 16));
            store64(d + i + 24, load64(s + i + 24));
            i = i + 32;
        }
        xsl_cp32(mpt_sl(d, n, e, 32), mpt_sl(s, n, e, 32));
    }
    return n;
}

// Leaf x of trie t whose value is a copy (a raw transaction, or
// xsl_put_gen's receipt) at the scratch's offset o: its RLP's length; 0
// when it would end past the scratch (the caller flushes and writes it at
// 0), XSL_SBT for a value of one byte (xsl_nput's, as it may be its own
// encoding).
// Budget: the static bound today; target 60 + its value's copy (est.): a
// transaction leaf: its header, then the copy.
@insns(2228981) fn xsl_leaf(t: u64, x: u64, o: u64) -> u64 {
    if x >= XSL_MAXND || o > XSL_SB {
        return xsl_halt();
    }
    let i = xsl_nc[x];
    let vl = xsl_vlen(t, i);
    if vl == 1 {
        return XSL_SBT;
    }
    let len = xsl_lhdr(x, o, vl);
    if len == 0 {
        return 0;
    }
    let d = mpt_sl(bufaddr(xsl_sb), XSL_SB, wadd(o, wsub(len, vl)), vl);
    if t == 0 {
        xsl_vcopy(d, xsl_tsrc(i, vl), vl);
    } else {
        xsl_vcopy(d, xsl_qsrc(i, vl), vl);
    }
    return len;
}

// Leaf x of the receipts trie whose value is hot receipt i (xsl_rput,
// written in place): as xsl_leaf.
// Budget: the static bound today; target 300 (est.): a hot receipt leaf:
// its header and xsl_rput.
@insns(3517) fn xsl_leaf_rc(x: u64, o: u64) -> u64 {
    if x >= XSL_MAXND || o > XSL_SB {
        return xsl_halt();
    }
    let i = xsl_nc[x];
    let vl = xsl_rlen(i);
    let len = xsl_lhdr(x, o, vl);
    if len == 0 {
        return 0;
    }
    xsl_rput(i, bufaddr(xsl_sb), XSL_SB, wadd(o, wsub(len, vl)), vl);
    return len;
}

// Branch x at the scratch's offset o: 16 child references (0x80 for a
// missing child), then an empty value. Its RLP's length, or 0 when it
// would end past the scratch.
// Budget: the static bound today; target 600 (est.): a branch of 16
// references, about 40 a transaction at 15 leaves a branch.
@insns(2942) fn xsl_branch(x: u64, o: u64) -> u64 {
    if x >= XSL_MAXND || o > XSL_SB {
        return xsl_halt();
    }
    let w = xsl_nk[x];
    let mask = w >> 32;
    let j0 = xsl_nc[x];
    let p = 1;
    let j = j0;
    let c = 0;
    while c < 16 fuel 16 {
        if ((mask >> c) & 1) == 1 {
            p = wadd(p, xsl_rl(j));
            j = wadd(j, 1);
        } else {
            p = wadd(p, 1);
        }
        c = c + 1;
    }
    if p > 545 {
        return xsl_halt();
    }
    let lh = xsl_hw(0xc0, p);
    let lhl = (lh >> 56) & 7;
    let len = lhl + p;
    if len > XSL_SB - o {
        return 0;
    }
    let sb = bufaddr(xsl_sb);
    store64(mpt_sl(sb, XSL_SBT, o, 8), lh & 0xffffffffffffff);
    let q = o + lhl;
    j = j0;
    c = 0;
    while c < 16 fuel 16 {
        if ((mask >> c) & 1) == 1 {
            q = wadd(q, xsl_refput(sb, XSL_SBT, q, j));
            j = wadd(j, 1);
        } else {
            store8(mpt_sl(sb, XSL_SBT, q, 1), 0x80);
            q = wadd(q, 1);
        }
        c = c + 1;
    }
    store8(mpt_sl(sb, XSL_SBT, q, 1), 0x80);
    if wadd(q, 1) != o + len {
        return xsl_halt();
    }
    return len;
}

// Node x's encoding at the scratch's offset o is in place (len bytes):
// the root queued for its hash into out, a node of 32 bytes or more queued
// for its hash into its reference slot (0xa0 and the hash), a smaller one
// copied there (inline). h queued so far: the new count.
// Budget: the static bound today; target 25 (est.): the node's hash queued
// or its inline copy.
@insns(158) @span(out, 32) @pre(h < XSL_HB) fn xsl_queue(x: u64, o: u64, len: Len, h: u64, out: u64) -> u64 {
    if x >= XSL_MAXND || o > XSL_SB || len > XSL_SB - o {
        return xsl_halt();
    }
    let sb = bufaddr(xsl_sb);
    let rs = XSL_RE * x;
    if x == 0 {
        xsl_hs[h] = sb + o;
        xsl_hl[h] = len;
        xsl_hd[h] = out;
        return h + 1;
    }
    if len >= 32 {
        xsl_ref[rs] = 33;
        xsl_ref[rs + 8] = 0xa0;
        xsl_hs[h] = sb + o;
        xsl_hl[h] = len;
        xsl_hd[h] = bufaddr(xsl_ref) + rs + 9;
        return h + 1;
    }
    xsl_ref[rs] = len;
    xsl_cp32(mpt_sl(bufaddr(xsl_ref), XSL_REB, rs + 8, 32), mpt_sl(sb, XSL_SBT, o, 32));
    return h;
}

// Node x of trie t by its fast path at the scratch's offset o: a leaf
// (xsl_leaf_rc for a hot receipt, else xsl_leaf) or a branch
// (xsl_branch): its RLP's length, 0 when it would end past the scratch,
// XSL_SBT when the node takes the generic path (an extension, a value of
// one byte).
// Budget: the static bound today; target the larger of its three callees
// (est.): one node: a leaf or a branch.
@insns(2235496) fn xsl_fast(t: u64, x: u64, o: u64) -> u64 {
    if x >= XSL_MAXND {
        return xsl_halt();
    }
    let kind = xsl_nk[x] & 255;
    if kind == 1 {
        return xsl_branch(x, o);
    }
    if kind != 0 {
        return XSL_SBT;
    }
    let i = xsl_nc[x];
    if t == 1 && i < XSL_MAXN && xsl_ql[i] == 0 {
        return xsl_leaf_rc(x, o);
    }
    return xsl_leaf(t, x, o);
}

@total fn xsl_flush(h: u64) -> u64 {
    if h > 0 && h <= XSL_HB {
        keccak256_many(h, xsl_hs, xsl_hl, xsl_hd);
    }
    return 0;
}

// Encodes and hashes the levels of the layout bottom-up, values from trie
// t, into out (the root's hash). Each level's nodes are encoded into the
// scratch and hashed in batches; a node under 32 bytes is copied into its
// reference slot instead (inline), except the root, hashed whatever its
// length. A level is flushed before the level above it is encoded.
@span(out, 32) fn xsl_hash(t: u64, out: u64) -> u64 {
    let lv = xsl_nlev;
    if lv >= XSL_NLEV {
        return xsl_halt();
    }
    while lv > 0 fuel XSL_NLEV {
        lv = lv - 1;
        let x = xsl_lev[lv];
        let e = xsl_lev[lv + 1];
        let o = 0;
        let h = 0;
        while x < e && x < XSL_MAXND fuel XSL_MAXND {
            if o > XSL_SB || h >= XSL_HB {
                xsl_flush(h);
                o = 0;
                h = 0;
            }
            let len = xsl_fast(t, x, o);
            if len == 0 {
                xsl_flush(h);
                o = 0;
                h = 0;
                len = xsl_fast(t, x, 0);
            }
            if len == 0 || len == XSL_SBT {
                let p = xsl_plen(t, x);
                if p > XSL_SB - 16 {
                    return xsl_halt();
                }
                len = rlp_hlen(p) + p;
                if len > XSL_SB - o {
                    xsl_flush(h);
                    o = 0;
                    h = 0;
                }
                if xsl_nput(t, x, o, p) != len {
                    return xsl_halt();
                }
            }
            if len > XSL_SB - o || h >= XSL_HB {
                return xsl_halt();
            }
            h = xsl_queue(x, o, len, h, out);
            o = o + len;
            x = x + 1;
        }
        xsl_flush(h);
    }
    return 0;
}

// ---- the address cache ----

// a's xsl_bc entry (its first word's index).
@total @span(a, 20) fn xsl_bslot(a: u64) -> u64 {
    let h = wmul(load64(a) ^ wmul(load64(a + 8), 0x9E3779B97F4A7C15) ^ wmul(load64(a + 12), 0xC2B2AE3D27D4EB4F), 0x165667B19E3779F9);
    return 5 * ((h >> 48) & (XSL_BCN - 1));
}

// 1 when entry e holds a's words.
@total @span(a, 20) fn xsl_bkeq(a: u64, e: u64) -> u64 {
    if e > XSL_BCW - 5 {
        return 0;
    }
    if xsl_bc[e] == load64(a) && xsl_bc[e + 1] == load64(a + 8) && xsl_bc[e + 2] == load64(a + 12) {
        return 1;
    }
    return 0;
}

// a's entry, filled now (two keccaks) unless it already holds a's bits.
// Budget: the static bound today; target 40 and two keccaks (est.): a hit,
// else two keccaks (xsl_k32).
@insns(1071) @span(a, 20) fn xsl_bget(a: u64) -> u64 {
    let e = xsl_bslot(a);
    if e > XSL_BCW - 5 {
        return xsl_halt();
    }
    if xsl_bkeq(a, e) == 1 && xsl_bc[e + 3] != 0 {
        return e;
    }
    xsl_bc[e] = load64(a);
    xsl_bc[e + 1] = load64(a + 8);
    xsl_bc[e + 2] = load64(a + 12);
    xsl_bc[e + 3] = xsl_bits1(a, 20);
    let w = bufaddr(xsl_pad);
    xsl_word(w, a);
    xsl_bc[e + 4] = xsl_bits1(w, 32);
    return e;
}

// a's bits as a log address (w 3) or as a topic word (w 4).
@span(a, 20) @pre(w >= 3 && w <= 4) fn xsl_bm(a: u64, w: u64) -> u64 {
    let e = xsl_bget(a);
    if e > XSL_BCW - 5 {
        return xsl_halt();
    }
    return xsl_bc[e + w];
}

// Hashes the queued addresses (as addresses and as words) 8 at a time and
// fills each job's entry, unless another address took it since.
fn xsl_bflush() -> u64 {
    let n = xsl_jn;
    let j = 0;
    let jb = bufaddr(xsl_jb);
    let jd = bufaddr(xsl_jd);
    while j < n && 2 * j + 1 < XSL_HB fuel XSL_JN {
        xsl_hs[2 * j] = jb + 64 * j;
        xsl_hl[2 * j] = 20;
        xsl_hd[2 * j] = jd + 64 * j;
        xsl_hs[2 * j + 1] = jb + 64 * j + 32;
        xsl_hl[2 * j + 1] = 32;
        xsl_hd[2 * j + 1] = jd + 64 * j + 32;
        j = j + 1;
    }
    xsl_flush(2 * n);
    j = 0;
    while j < n fuel XSL_JN {
        let e = xsl_je[j];
        let a = mpt_sl(jb, XSL_JB, 64 * j, 20);
        if xsl_bkeq(a, e) == 1 && e <= XSL_BCW - 5 && xsl_bc[e + 3] == 0 {
            xsl_bc[e + 3] = xsl_pack(mpt_sl(jd, XSL_JB, 64 * j, 32), 20);
            xsl_bc[e + 4] = xsl_pack(mpt_sl(jd, XSL_JB, 64 * j + 32, 32), 32);
        }
        j = j + 1;
    }
    xsl_jn = 0;
    return 0;
}

// Queues a's hashes unless its entry holds or awaits them: the entry takes
// a's words now (bits 0: pending), xsl_bflush fills it.
// Budget: the static bound today; target 60 (est.): one address queued for
// its two hashes.
@insns(250) @span(a, 20) fn xsl_bpre(a: u64) -> u64 {
    let e = xsl_bslot(a);
    if e > XSL_BCW - 5 {
        return xsl_halt();
    }
    if xsl_bkeq(a, e) == 1 {
        return 0;
    }
    let j = xsl_jn;
    if j >= XSL_JN {
        return xsl_halt();
    }
    xsl_bc[e] = load64(a);
    xsl_bc[e + 1] = load64(a + 8);
    xsl_bc[e + 2] = load64(a + 12);
    xsl_bc[e + 3] = 0;
    xsl_bc[e + 4] = 0;
    let q = mpt_sl(bufaddr(xsl_jb), XSL_JB, 64 * j, 64);
    xsl_cp20(q, a);
    xsl_word(q + 32, a);
    xsl_je[j] = e;
    xsl_jn = j + 1;
    return 0;
}

// ---- the helper ----

@span(return, XSL_SH) fn xsl_shp() -> u64 {
    if xsl_sh == 0 {
        return xsl_halt();
    }
    return xsl_sh;
}

// The helper's loop: wait for a sequence number, take the block's pairs
// into its own arrays, compute their root (xsl_root) and answer. It dies
// with the caller (xo_pdeath) and exits on XSL_STOP.
fn xsl_serve(ppid: u64) -> u64 {
    xo_pdeath(ppid);
    let sh = xsl_shp();
    let last = 0;
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        it = it + 1;
        let r = load64(sh + XSL_S_REQ);
        if r == last {
            xo_wait(sh + XSL_S_REQ, r, 100000000);
        } else if r == XSL_STOP {
            xo_exit(0);
        } else {
            let n = load64(sh + XSL_S_N);
            let e = XSL_E_N;
            if n <= XSL_MAXN {
                let tp = mpt_sl(sh, XSL_SH, XSL_S_TP, 8 * XSL_MAXN);
                let tl = mpt_sl(sh, XSL_SH, XSL_S_TL, 8 * XSL_MAXN);
                let k = 0;
                while k < n && k < XSL_MAXN fuel XSL_MAXN {
                    xsl_tp[k] = load64(tp + 8 * k);
                    xsl_tl[k] = load64(tl + 8 * k);
                    k = k + 1;
                }
                e = xsl_root(n, bufaddr(xsl_hroot));
            }
            xsl_cp32(sh + XSL_S_ROOT, bufaddr(xsl_hroot));
            store64(sh + XSL_S_ERR, e);
            store64(sh + XSL_S_DONE, r);
            xo_wake(sh + XSL_S_DONE, 1);
            last = r;
        }
    }
    return 0;
}

// Fork the helper (after xsl_init, and after every mapping the raw
// transactions will lie in): 0, or 1 when a helper runs already or the
// fork fails (xsl_block then computes both tries itself).
fn xsl_start() -> u64 {
    if xsl_sh != 0 || xsl_ready == 0 {
        return 1;
    }
    xsl_sh = xo_map(XSL_SH, 0);
    let sh = xsl_shp();
    store64(sh + XSL_S_REQ, 0);
    store64(sh + XSL_S_DONE, 0);
    xsl_seq = 0;
    let me = xo_getpid();
    let pid = xo_fork();
    if pid == 0 {
        xsl_serve(me);
        xo_exit(0);
    }
    if xo_bad(pid) == 1 {
        xsl_sh = 0;
        return 1;
    }
    xsl_hpid = pid;
    return 0;
}

// Stop the helper and reap it (xsl_block computes both tries again).
fn xsl_stop() -> u64 {
    if xsl_sh == 0 {
        return 0;
    }
    let sh = xsl_shp();
    store64(sh + XSL_S_REQ, XSL_STOP);
    xo_wake(sh + XSL_S_REQ, 1);
    xo_reap(xsl_hpid);
    xsl_sh = 0;
    xsl_hpid = 0;
    return 0;
}

// Post block n's pairs to the helper: its sequence number. The pairs are
// overwritten only once the helper answered the last post (a block
// refused after its post leaves that answer unread).
fn xsl_hpost(n: u64) -> u64 {
    let sh = xsl_shp();
    if n > XSL_MAXN {
        return xsl_halt();
    }
    if xsl_seq != 0 && load64(sh + XSL_S_DONE) != xsl_seq {
        if xsl_hwait(xsl_seq, bufaddr(xsl_hroot)) == XSL_E_HELPER {
            return 0;
        }
    }
    let tp = mpt_sl(sh, XSL_SH, XSL_S_TP, 8 * XSL_MAXN);
    let tl = mpt_sl(sh, XSL_SH, XSL_S_TL, 8 * XSL_MAXN);
    let k = 0;
    while k < n && k < XSL_MAXN fuel XSL_MAXN {
        store64(tp + 8 * k, xsl_tp[k]);
        store64(tl + 8 * k, xsl_tl[k]);
        k = k + 1;
    }
    store64(sh + XSL_S_N, n);
    xsl_seq = wadd(xsl_seq, 1);
    if xsl_seq >= XSL_STOP {
        xsl_seq = 1;
    }
    // the pairs and n before the sequence number (x86 keeps stores in order)
    store64(sh + XSL_S_REQ, xsl_seq);
    xo_wake(sh + XSL_S_REQ, 1);
    return xsl_seq;
}

// The helper's answer to sequence number q into out: xsl_root's result;
// XSL_E_HELPER when the helper died (the caller computes the root then).
@span(out, 32) fn xsl_hwait(q: u64, out: u64) -> u64 {
    let sh = xsl_shp();
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        let d = load64(sh + XSL_S_DONE);
        if d == q {
            xsl_cp32(out, sh + XSL_S_ROOT);
            return load64(sh + XSL_S_ERR);
        }
        if it > 64 {
            xo_wait(sh + XSL_S_DONE, d, 10000000);
            if it % 64 == 0 && xo_wait4(xsl_hpid, 1) == xsl_hpid {
                xsl_sh = 0;
                xsl_hpid = 0;
                return XSL_E_HELPER;
            }
        }
        it = it + 1;
    }
    return XSL_E_HELPER;
}

// ---- a block ----

// a's bits (w 3: as a log address, 4: as a topic word) when its entry
// holds them, else 0 with its hashes queued (xsl_bpre).
// Budget: the static bound today; target 40 (est.): an address cache hit; a
// miss queues, xsl_bpre.
@insns(363) @span(a, 20) @pre(w >= 3 && w <= 4) fn xsl_bhit(a: u64, w: u64) -> u64 {
    let e = xsl_bslot(a);
    if xsl_bkeq(a, e) == 1 && e <= XSL_BCW - 5 {
        let m = xsl_bc[e + w];
        if m != 0 {
            return m;
        }
    }
    xsl_bpre(a);
    return 0;
}

// The bits of the memos of the successful memo transfers among 0..n-1,
// hashed XSL_HB at a time.
fn xsl_memos(n: u64) -> u64 {
    let md = bufaddr(xsl_md);
    let j = 0;
    let k = 0;
    while k <= n && k <= XSL_MAXN fuel 131073 {
        if j == XSL_HB || (k == n && j > 0) {
            xsl_flush(j);
            let q = 0;
            while q < j && q < XSL_HB fuel XSL_HB {
                let t = xsl_mk[q];
                if t < XSL_MAXN {
                    xsl_mm[t] = xsl_pack(mpt_sl(md, 131072, 32 * q, 32), 32);
                }
                q = q + 1;
            }
            j = 0;
        }
        if k < n && k < XSL_MAXN && xsl_ql[k] == 0 && xsl_mo[k] != 0 && (xsl_rs[k] & 255) == 1 && j < XSL_HB {
            let tl = xsl_tl[k];
            xsl_hs[j] = mpt_sl(xsl_tsrc(k, tl), tl, xsl_mo[k], 32);
            xsl_hl[j] = 32;
            xsl_hd[j] = md + 32 * j;
            xsl_mk[j] = k;
            j = j + 1;
        }
        k = k + 1;
    }
    return 0;
}

// Each transaction's cumulative gas, each hot receipt's address and memo
// bits and the block's bloom (xsl_bl): its hot receipts' logs and
// xsl_put_gen's blooms. One lookup per address; the misses are hashed 8
// at a time (xsl_bflush), then looked up again.
fn xsl_prep(n: u64) -> u64 {
    if n > XSL_MAXN {
        return XSL_E_N;
    }
    let bl = bufaddr(xsl_bl);
    xsl_bzero(bl);
    xsl_bor(bl, bufaddr(xsl_gbl));
    let cum = 0;
    let k = 0;
    while k < n fuel XSL_MAXN {
        // gas used is below 2^32 (xsl_put), so cum stays below 2^49
        cum = wadd(cum, (xsl_rs[k] >> 8) & 0xffffffff);
        xsl_cum[k] = cum;
        if xsl_ql[k] == 0 {
            // room for this transaction's three addresses (xsl_bpre queues, never flushes)
            if xsl_jn > XSL_JN - 3 {
                xsl_bflush();
            }
            let r0 = xsl_rec(k);
            xsl_mt[k] = xsl_bhit(mpt_sl(r0, XR_SZ, XR_TOKEN, 20), 3);
            xsl_ms[k] = xsl_bhit(mpt_sl(r0, XR_SZ, XR_SENDER, 20), 4);
            xsl_mr[k] = xsl_bhit(mpt_sl(r0, XR_SZ, XR_TO, 20), 4);
        }
        k = k + 1;
    }
    xsl_bflush();
    xsl_memos(n);
    k = 0;
    while k < n fuel XSL_MAXN {
        if xsl_ql[k] == 0 {
            if xsl_mt[k] == 0 || xsl_ms[k] == 0 || xsl_mr[k] == 0 {
                let r = xsl_rec(k);
                // each read before the next lookup, which may take its entry
                xsl_mt[k] = xsl_bm(mpt_sl(r, XR_SZ, XR_TOKEN, 20), 3);
                xsl_ms[k] = xsl_bm(mpt_sl(r, XR_SZ, XR_SENDER, 20), 4);
                xsl_mr[k] = xsl_bm(mpt_sl(r, XR_SZ, XR_TO, 20), 4);
            }
            if (xsl_rs[k] & 255) == 1 {
                xsl_bits4(bl, xsl_mt[k], xsl_m_t, xsl_ms[k], xsl_mr[k]);
                if xsl_mo[k] != 0 {
                    xsl_bits(bl, xsl_m_mt);
                    xsl_bits(bl, xsl_mm[k]);
                }
            }
            if xsl_rf[k] != 0 {
                xsl_bits4(bl, xsl_m_ft, xsl_m_t, xsl_ms[k], xsl_m_fm);
            }
        }
        k = k + 1;
    }
    return 0;
}

// Once, before any block: the fee token (20 bytes at ftok) and the
// constants (the Transfer topic, the fee manager, their bits, the empty
// root).
@span(ftok, 20) fn xsl_init(ftok: u64) -> u64 {
    let tp = bufaddr(xsl_topic);
    store64(tp, xsl_bswap(0xddf252ad1be2c89b));
    store64(tp + 8, xsl_bswap(0x69c2b068fc378daa));
    store64(tp + 16, xsl_bswap(0x952ba7f163c4a116));
    store64(tp + 24, xsl_bswap(0x28f55a4df523b3ef));
    let fm = bufaddr(xsl_fm);
    xsl_bzero32(fm);
    store8(fm, 0xfe);
    store8(fm + 1, 0xec);
    let ft = bufaddr(xsl_ftok);
    xsl_bzero32(ft);
    xsl_cp20(ft, ftok);
    xsl_m_t = xsl_bits1(tp, 32);
    let mt = bufaddr(xsl_mtopic);
    store64(mt, xsl_bswap(0x57bc7354aa85aed3));
    store64(mt + 8, xsl_bswap(0x39e000bccffabbc5));
    store64(mt + 16, xsl_bswap(0x29466af35f0772c8));
    store64(mt + 24, xsl_bswap(0xf8ee1145927de7f0));
    xsl_m_mt = xsl_bits1(mt, 32);
    xsl_m_ft = xsl_bits1(ft, 20);
    let w = bufaddr(xsl_pad);
    xsl_word(w, fm);
    xsl_m_fm = xsl_bits1(w, 32);
    xsl_e80[0] = 0x80;
    keccak256(bufaddr(xsl_e80), 1, bufaddr(xsl_eroot));
    xsl_ready = 1;
    return 0;
}

@total @span(d, 32) fn xsl_bzero32(d: u64) -> u64 {
    store64(d, 0);
    store64(d + 8, 0);
    store64(d + 16, 0);
    store64(d + 24, 0);
    return 0;
}

// Value k of the next xsl_root (or raw transaction k of the next block):
// the l bytes at p, which stay mapped and unchanged until it returns. 0,
// else XSL_E_PUT (refused, and the next xsl_root or xsl_block fails).
fn xsl_val(k: u64, p: u64, l: u64) -> u64 {
    if k >= XSL_MAXN || l == 0 || l > XSL_VMAX {
        xsl_bad = 1;
        return XSL_E_PUT;
    }
    xsl_tp[k] = p;
    xsl_tl[k] = l;
    return 0;
}

// Transaction k of the next block in the hot shape: its raw bytes (rl at
// raw), its record (XR_SZ bytes at rec: amount, sender, recipient, token,
// the kind and calldata offset in its flags), its status (1: the call
// succeeded, 0: it reverted), gas used (below 2^32) and fee (token units;
// 0 at a zero price: no fee log). The bytes stay mapped and unchanged
// until xsl_block returns. 0, else XSL_E_PUT (refused, and the next
// xsl_block fails): a kind other than transfer and transferWithMemo, or a
// memo's calldata (100 bytes) past the raw bytes.
// Budget: the static bound today; target 30 (est.): a transaction's inputs
// recorded.
@insns(85) @span(rec, XR_SZ) fn xsl_put(k: u64, raw: u64, rl: u64, rec: u64, st: u64, gas: Gas, fee: u64) -> u64 {
    let f = xr_flags(rec);
    let kind = (f >> XR_K_SHIFT) & 15;
    let cd = (f >> XR_CD_SHIFT) & 0xfff;
    let mo = 0;
    if kind == XR_K_MEMO && cd <= rl && rl - cd >= 100 {
        mo = cd + 68;
    } else if kind != XR_K_TRANSFER {
        xsl_bad = 1;
        return XSL_E_PUT;
    }
    if k >= XSL_MAXN || st > 1 || gas > 0xffffffff || xsl_val(k, raw, rl) != 0 {
        xsl_bad = 1;
        return XSL_E_PUT;
    }
    xsl_mo[k] = mo;
    xsl_qp[k] = 0;
    xsl_ql[k] = 0;
    xsl_rp[k] = rec;
    xsl_rs[k] = st | (gas << 8);
    xsl_rf[k] = fee;
    return 0;
}

// xsl_put from the transaction's decoded record rec (XR_SZ bytes, kept
// until xsl_block returns): its raw bytes at raw + its XR_RAW offset
// (raw the producer's raw arena of cap bytes, xr_raw_len bytes, checked
// inside it), with the kernel's status, gas used and fee.
// Budget: the static bound today; target 40 (est.): xsl_put from the
// decoded record.
@insns(134) @span(rec, XR_SZ) fn xsl_put_xr(k: u64, rec: u64, raw: u64, cap: u64, st: u64, gas: Gas, fee: u64) -> u64 {
    let ro = load64(rec + XR_RAW);
    let rl = xr_raw_len(rec);
    if ro > cap || rl > cap - ro {
        xsl_bad = 1;
        return XSL_E_PUT;
    }
    return xsl_put(k, wadd(raw, ro), rl, rec, st, gas, fee);
}

// Transaction k of the next block in any other shape: its raw bytes, its
// receipt's encoding (ql bytes at q, as the node puts it in the receipts
// trie), its gas used and its receipt's bloom (ORed into the block's now).
@insns(830) @span(bloom, 256) fn xsl_put_gen(k: u64, raw: u64, rl: u64, q: u64, ql: u64, gas: Gas, bloom: u64) -> u64 {
    if k >= XSL_MAXN || ql == 0 || ql > XSL_VMAX || gas > 0xffffffff || xsl_val(k, raw, rl) != 0 {
        xsl_bad = 1;
        return XSL_E_PUT;
    }
    xsl_qp[k] = q;
    xsl_ql[k] = ql;
    xsl_mo[k] = 0;
    xsl_rp[k] = 0;
    xsl_rs[k] = gas << 8;
    xsl_rf[k] = 0;
    xsl_bor(bufaddr(xsl_gbl), bloom);
    return 0;
}

// The ordered trie root of values 0..n-1 (xsl_val) into out: 0, or an
// XSL_E_* code.
@span(out, 32) fn xsl_root(n: u64, out: u64) -> u64 {
    if xsl_ready == 0 {
        return XSL_E_INIT;
    }
    if xsl_bad != 0 {
        xsl_bad = 0;
        return XSL_E_PUT;
    }
    if n == 0 {
        xsl_cp32(out, bufaddr(xsl_eroot));
        return 0;
    }
    let e = xsl_shape(n);
    if e != 0 {
        return e;
    }
    return xsl_hash(0, out);
}

// ---- the node's open ordered trie (store/mpt.tl's entries) ----

// 1 when mpt.tl entry e's key is rlp(k) (the keys above: the byte k for
// 1 <= k < 128, 0x80 for 0, 0x81 k below 256, 0x82 and two bytes below
// 2^16, 0x83 and three bytes below 2^24), else 0.
fn xsl_mkey(e: u64, k: u64) -> u64 {
    let kl = mpt_kl(e);
    if k < 128 {
        if kl != 1 {
            return 0;
        }
        let b = load8(mpt_kp(e, 1));
        if k == 0 {
            if b == 0x80 {
                return 1;
            }
            return 0;
        }
        if b == k {
            return 1;
        }
        return 0;
    }
    if k < 256 {
        if kl != 2 {
            return 0;
        }
        let p = mpt_kp(e, 2);
        if load8(p) == 0x81 && load8(p + 1) == k {
            return 1;
        }
        return 0;
    }
    if k < 65536 {
        if kl != 3 {
            return 0;
        }
        let p = mpt_kp(e, 3);
        if load8(p) == 0x82 && load8(p + 1) == k >> 8 && load8(p + 2) == (k & 255) {
            return 1;
        }
        return 0;
    }
    if k >= 16777216 || kl != 4 {
        return 0;
    }
    let p = mpt_kp(e, 4);
    if load8(p) == 0x83 && load8(p + 1) == k >> 16 && load8(p + 2) == ((k >> 8) & 255) && load8(p + 3) == (k & 255) {
        return 1;
    }
    return 0;
}

// The ordered trie of mpt.tl's entries m .. mpt_n - 1 (the entries put
// since a mark, as store/trie_iface.tl's trie_begin takes one) by
// xsl_root, when entry m + k's key is rlp(k) for every k and there are 2
// to XSL_MAXN of them: their root into out and 1, else 0 (out untouched).
// The values are read in place, in mpt.tl's arena (unchanged until this
// returns); the entries stay. The root is mpt_root's of the same entries
// byte for byte: an ordered trie's shape is a function of n alone (above)
// and both encode the same nodes; xsl_root only skips the sort and the
// top-down walk, and hashes each level in keccak256_many batches.
@span(out, 32) fn xsl_mpt_root(m: u64, out: u64) -> u64 {
    if xsl_ready == 0 || m >= mpt_n {
        return 0;
    }
    let n = mpt_n - m;
    if n < 2 || n > XSL_MAXN {
        return 0;
    }
    let k = 0;
    while k < n fuel XSL_MAXN {
        let e = wadd(m, k);
        if xsl_mkey(e, k) == 0 {
            return 0;
        }
        let vl = mpt_vl(e);
        if xsl_val(k, mpt_vp(e, vl), vl) != 0 {
            xsl_bad = 0;
            return 0;
        }
        k = k + 1;
    }
    if xsl_root(n, out) != 0 {
        return 0;
    }
    return 1;
}

// The block of transactions 0..n-1 (each put since the last block):
// out = its transactions root (32 bytes), receipts root (32 @32) and logs
// bloom (256 @64). 0, or an XSL_E_* code. Its receipts stay readable
// (xsl_receipt) until the next block's puts.
@span(out, 320) fn xsl_block(n: u64, out: u64) -> u64 {
    if xsl_ready == 0 {
        return XSL_E_INIT;
    }
    let e = 0;
    if xsl_bad != 0 {
        e = XSL_E_PUT;
    } else if n > XSL_MAXN {
        e = XSL_E_N;
    }
    let q = 0;
    if e == 0 && n > 0 && xsl_sh != 0 {
        q = xsl_hpost(n);
    }
    if e == 0 {
        e = xsl_prep(n);
    }
    if e == 0 && n == 0 {
        xsl_cp32(out, bufaddr(xsl_eroot));
        xsl_cp32(mpt_sl(out, 320, 32, 32), bufaddr(xsl_eroot));
    } else if e == 0 {
        e = xsl_shape(n);
        if e == 0 {
            xsl_hash(1, mpt_sl(out, 320, 32, 32));
            if q != 0 {
                e = xsl_hwait(q, out);
                if e == XSL_E_HELPER {
                    e = 0;
                    q = 0;
                }
            }
            if q == 0 {
                xsl_hash(0, out);
            }
        }
    }
    rlp_copy(mpt_sl(out, 320, 64, 256), bufaddr(xsl_bl), 256);
    xsl_bzero(bufaddr(xsl_gbl));
    xsl_bad = 0;
    return e;
}

// Hot receipt k of the last xsl_block at b[off..] of the cap-byte span b:
// its length.
@insns(2560) @span(b, cap) fn xsl_receipt(k: u64, b: u64, cap: u64, off: Off) -> u64 {
    return xsl_rput(k, b, cap, off, xsl_rlen(k));
}
