// The follower's transaction pool for its JSON-RPC (node/rpc.tl):
// eth_sendRawTransaction, txpool_status / txpool_content /
// txpool_contentFrom / txpool_inspect, and pooled transactions for
// eth_getTransactionByHash and pending transaction filters (node/rpc_filter.tl),
// as the Rust tempo node's pool admits and serves them (reth's
// EthTransactionValidator and TxPoolApi under Tempo's TempoTransactionValidator,
// crates/transaction-pool/src/validator.rs).
//
// Admission of one raw transaction (EIP-2718 bytes):
//  - decode (the bytes must be exactly one transaction) and recover the
//    sender; its hash is keccak256 of the bytes;
//  - Tempo's pool-only checks in validator.rs order: no system transaction,
//    the size limit (reth's default 128 KiB), the 0x76 field limits and the
//    valid_before propagation buffer (tip timestamp + 3 s);
//  - the chain id, then the transaction executed by handler.tl's exec_tx in a
//    block opened on the head state with the head's env and base fee 0, and
//    dropped (state_begin_block .. state_abort), with the sender's account
//    nonce (or its 2D nonce key) set to the transaction's: what the Rust pool
//    runs as validate_tx (intrinsic gas, value, fee token, funds, keychain);
//    an execution that reverts still admits;
//  - nonce too low against the head state (account nonce, or the 2D key's);
//  - pool rules: a known hash is "already known"; a transaction at a pooled
//    one's sender / nonce key / nonce replaces it only with both fee caps
//    10% higher (reth's PriceBumpConfig), else "replacement transaction
//    underpriced".
// Each entry is pending when its nonce chain from the head state is complete
// (expiring nonces always) and its fee cap reaches the head's base fee, else
// queued; entries are classified again after every block, which also drops
// the ones it included and the ones whose nonce it used. A transaction
// entering pending is announced to pending filters (rpc_pending_add).
//
// Block builder hand-off: each transaction entering pending also goes to
// pl_sink_add(raw, len, hash), and one replaced by a higher-priced one at
// its nonce to pl_sink_del(hash). The follower links node/rpc_sink_none.tl
// (no builder); a validator links node/val_rpc.tl, whose sink is its block
// builder's mempool (node/mempool.tl mp_add), so transactions sent over
// RPC reach node_propose once their nonce chain is complete (a queued one
// never burns a build). After every block the pending entries are offered
// again (rpool_on_block), so one the builder dropped comes back while the
// pool still holds it.
//
// Entries keep their raw bytes (a PL_SMALL slot each, a buffer of its own
// for a longer one) and are decoded again to be written. The store (below)
// is hash indexed, so admission and a block's classification cost the same
// with 100,000 entries pooled as with ten. Names pl_.

@deterministic;

const PL_N = 524288;               // a power of two: the most slots the store takes (pl_n: the slots it has)
const PL_NMIN = 131072;            // the fewest (a power of two)
const PL_SLOTB = 1536;             // bytes a used slot costs: its PL_SMALL raw bytes, 32 x 3 keys, 31 words, 6 index cells
const PL_SMALL = 1024;             // raw bytes kept in an entry's own slot
const PL_NONE = 18446744073709551615;
const PL_LN = 65536;               // a power of two: dropped nonce lanes remembered (pl_lost_*)
const PL_SHEDK = 8589934592;       // pl_key: below it only entries of a dropped lane
const PL_MAXIN = 131072;           // reth DEFAULT_MAX_TX_INPUT_BYTES
const PL_FEE_FLOOR = 600000000;    // tempo TEMPO_T7_BASE_FEE_FLOOR: the reference pool's minimum fee cap
const PL_BUFCAP = 1048576;
const PL_TXBN = 1048608;           // PL_BUFCAP + 32
const PL_PENDING = 1;
const PL_QUEUED = 2;
enum NonceKind {
    Proto,
    TwoD,
    Expiring,
}

var pl_ready: u64;
var pl_used: [u64; PL_N];
var pl_len: [Len; PL_N];
var pl_kind: [u64; PL_N];
@cell(nonce) var pl_nonce: [Nonce; PL_N];
var pl_mf: [u64; PL_N];            // max fee per gas (gas price), saturated to u64
var pl_mp: [u64; PL_N];            // max priority fee (0 for legacy / 2930)
var pl_gas: [Gas; PL_N];
var pl_ty: [u64; PL_N];
var pl_seq: [u64; PL_N];
var pl_new: [u64; PL_N];           // turned pending, not announced yet
var pl_sub: [u64; PL_N];
var pl_vb: [u64; PL_N];
var pl_raw: u64;                   // PL_N x PL_SMALL
var pl_bigm: u64;                  // PL_N x PL_MAXIN: a longer transaction's bytes, at its slot's PL_MAXIN
var pl_hash: u64;                  // PL_N x 32
var pl_from: u64;                  // PL_N x 32 (20 used)
var pl_nk: u64;                    // PL_N x 32: the nonce key (zero for the account nonce)
@capacity(PL_N, fatal) var pl_count: u64;   // used slots; pl_put exits when all PL_N are
var pl_n: u64;                     // the store's slots (pl_init: lib/layout.tl ly_slots), at most PL_N
var pl_hw: u64;                    // slots below it were ever used: what a scan of the store reads
var pl_hm: u64;                    // the index tables' mask: 2 * pl_n cells of their PL_HN
var pl_seqn: u64;
var pl_buf: u64;                   // PL_BUFCAP: the request's bytes
var pl_txb: u64;                   // PL_BUFCAP + 32: the decode form
var pl_w: u64;                     // scratch 32-byte words
var pl_env: u64;                   // BE_SIZE: the head block's env
var pl_xenv: u64;                  // BE_SIZE: the validation env (base fee 0)
var pl_msg: u64;                   // 4096
var pl_mn: u64;
var pl_save_pn: u64;

// Capacity (pl_init: the defaults, or TL_POOL_* in the environment): the
// store has pl_n slots, the smallest power of two from PL_NMIN that holds
// both count caps with 1,024 to spare each (lib/layout.tl ly_slots: at most
// PL_N, and at most what an eighth of the memory holds at PL_SLOTB bytes a
// slot); a cap it cannot hold is clamped to pl_n / 2 - 1,024, and the
// startup line ("pool: slots= pending= queued= ...") says so. Then the
// pending and queued subpools each hold at most a count and a byte total
// of raw transactions; transactions a peer gossiped (rpool_gossip_in) take
// at most PL_GPCT percent of each, so the rest stays for the node's own
// RPC clients, and a gossiped one never evicts one sent here. A sender's
// first PL_SLOTS transactions of a nonce lane go last when a subpool must
// make room, and it may hold at most PL_AQMAX queued ones: past what one
// client's pipelined batches put out of order when the RPC front workers
// (node/rpc_workers.tl) hand them over in another order than they were sent.
const PL_CAP_P = 50000;            // TL_POOL_PENDING
const PL_CAP_Q = 50000;            // TL_POOL_QUEUED
const PL_CAPB_MB = 64;             // TL_POOL_PENDING_MB, TL_POOL_QUEUED_MB
const PL_SLOTS = 16;               // TL_POOL_SLOTS
const PL_AQMAX = 4096;             // TL_POOL_ACCOUNT_QUEUED
const PL_GPCT = 75;                // TL_POOL_GOSSIP_PCT
var pl_cap_p: u64;
var pl_cap_q: u64;
var pl_capb_p: u64;
var pl_capb_q: u64;
var pl_slots: u64;
var pl_aqmax: u64;
var pl_gpct: u64;
var pl_xmode: u64;                 // TL_POOL_EXEC=1: admission runs the whole transaction (pl_exec)
var pk_cap_p: [u8; 24] = "TL_POOL_PENDING=";
var pk_cap_q: [u8; 24] = "TL_POOL_QUEUED=";
var pk_capb_p: [u8; 24] = "TL_POOL_PENDING_MB=";
var pk_capb_q: [u8; 24] = "TL_POOL_QUEUED_MB=";
var pk_slots: [u8; 16] = "TL_POOL_SLOTS=";
var pk_aqmax: [u8; 24] = "TL_POOL_ACCOUNT_QUEUED=";
var pk_gpct: [u8; 24] = "TL_POOL_GOSSIP_PCT=";
var pk_xmode: [u8; 16] = "TL_POOL_EXEC=";
var pk_afast: [u8; 16] = "TL_ADM_FAST=";   // 0: no admission fast path (node/adm_fast.tl)
var pk_apre: [u8; 16] = "TL_ADM_PRE=";     // 0: the front workers' share of it unused

// the decoded transaction's fields (pl_fields)
@cell(nonce) var plf_nonce: Nonce;
var plf_gas: Gas;
var plf_mf: u64;
var plf_mp: u64;
var plf_chain: u64;
var plf_has_chain: u64;
var plf_kind: NonceKind;
var plf_vb: u64;
var plf_va: u64;
var plf_ncalls: u64;
var plf_nk: u64;                   // 32
var pl_has_value: u64;
var pl_ireq: u64;                  // pl_intrinsic: the intrinsic gas
var pl_freq: u64;                  // and the floor

var rn_sendRaw: [u8; 24] = "eth_sendRawTransaction";
var rn_txpStatus: [u8; 16] = "txpool_status";
var rn_txpContent: [u8; 16] = "txpool_content";
var rn_txpContentFrom: [u8; 24] = "txpool_contentFrom";
var rn_txpInspect: [u8; 16] = "txpool_inspect";
var rk_pending_p: [u8; 8] = "pending";
var rk_queued_p: [u8; 8] = "queued";
var pm_empty: [u8; 24] = "empty transaction data";
var pm_decode: [u8; 40] = "failed to decode signed transaction";
var pm_sig: [u8; 40] = "invalid transaction signature";
var pm_known: [u8; 16] = "already known";
var pm_fcap: [u8; 48] = "fee cap less than base fee: max_fee_per_gas ";
var pm_fbase: [u8; 16] = ", base_fee ";
var pm_full: [u8; 16] = "txpool is full";
var pm_shed: [u8; 64] = "txpool is full: an earlier nonce of the sender was dropped";
var pm_repl: [u8; 40] = "replacement transaction underpriced";
var pm_type: [u8; 32] = "transaction type not supported";
var pm_over: [u8; 40] = "oversized data: transaction size ";
var pm_limit: [u8; 16] = ", limit ";
var pm_chain: [u8; 40] = "invalid chain id: expected ";
var pm_got: [u8; 8] = ", got ";
var pm_low: [u8; 32] = "nonce too low: next nonce ";
var pm_txn: [u8; 16] = ", tx nonce ";
var pm_intr: [u8; 40] = "intrinsic gas too low: required ";
var pm_floor: [u8; 40] = "gas limit below floor gas: required ";
var pm_cap: [u8; 32] = "transaction gas limit ";
var pm_capb: [u8; 16] = " exceeds cap ";
var pm_blk: [u8; 32] = " exceeds block gas limit ";
var pm_value: [u8; 32] = "value transfer not allowed";
var pm_tip: [u8; 40] = "priority fee greater than max fee";
var pm_vb1: [u8; 16] = "'valid_before' ";
var pm_vb2: [u8; 64] = " is too close to current time (min allowed: ";
var pm_close: [u8; 4] = ")";
var pm_funds1: [u8; 64] = "insufficient funds for gas * price + value: have ";
var pm_funds2: [u8; 8] = " want ";
var pm_rejected: [u8; 24] = "transaction rejected";
var pm_eoa: [u8; 24] = "caller has code";
var pm_nostate: [u8; 24] = "state unavailable";
var pm_nonce_addr: [u8; 8] = "NONCE";
var pm_arrow: [u8; 8] = ": ";
var pm_wei: [u8; 16] = " wei + ";
var pm_gasx: [u8; 16] = " gas × ";
var pm_wei2: [u8; 8] = " wei";
var pm_create: [u8; 24] = "contract creation";

fn pl_init() -> u64 {
    if pl_ready == 1 {
        return 0;
    }
    pl_ready = 1;
    pl_cap_p = imp_env(bufaddr(pk_cap_p), 16, PL_CAP_P);
    pl_cap_q = imp_env(bufaddr(pk_cap_q), 15, PL_CAP_Q);
    let mbp = imp_env(bufaddr(pk_capb_p), 19, PL_CAPB_MB);
    let mbq = imp_env(bufaddr(pk_capb_q), 18, PL_CAPB_MB);
    pl_capb_p = wmul(mbp, 1048576);
    pl_capb_q = wmul(mbq, 1048576);
    pl_slots = imp_env(bufaddr(pk_slots), 14, PL_SLOTS);
    pl_aqmax = imp_env(bufaddr(pk_aqmax), 23, PL_AQMAX);
    pl_gpct = imp_env(bufaddr(pk_gpct), 19, PL_GPCT);
    pl_xmode = imp_env(bufaddr(pk_xmode), 13, 0);
    af_on = imp_env(bufaddr(pk_afast), 12, 1);
    af_pre = imp_env(bufaddr(pk_apre), 11, 1);
    // the store sized for both subpools with room for a promotion's
    // overflow, then each cap at most what it holds
    let rp = pl_cap_p;
    let rq = pl_cap_q;
    let need = pl_cap_p;
    if pl_cap_q > need {
        need = pl_cap_q;
    }
    let sn = ly_slots(need, PL_SLOTB, PL_NMIN, PL_N);
    if sn < PL_NMIN {
        sn = PL_NMIN;                   // never: ly_slots answers from PL_NMIN to PL_N
    }
    if sn > PL_N {
        sn = PL_N;
    }
    pl_n = sn;
    pl_hm = 2 * sn - 1;
    let lim = sn / 2 - 1024;
    if pl_cap_p < 1 {
        pl_cap_p = 1;
    }
    if pl_cap_q < 1 {
        pl_cap_q = 1;
    }
    if pl_cap_p > lim {
        pl_cap_p = lim;
    }
    if pl_cap_q > lim {
        pl_cap_q = lim;
    }
    if pl_gpct > 100 {
        pl_gpct = 100;
    }
    pl_maps();
    pl_ix_init();
    let f = 0;
    while f < sn && f < PL_N fuel PL_N {
        pl_fr[f] = wsub(wsub(sn, 1), f);
        f = f + 1;
    }
    pl_nfr = sn;
    pl_hw = 0;
    // the store and the caps in effect, one line (lib/layout.tl)
    ly_pool_report_to(2, pl_n, pl_cap_p, rp, pl_cap_q, rq, mbp, mbq);
    return 0;
}

// The pool's buffers, mapped at startup (pl_static_init, from node/val_glue.tl
// nd_warm) or at the first pl_init in a build that does not call it: private
// MAP_NORESERVE mappings left untouched until an entry uses them, and five
// arena blocks, so only when the range is mapped changes. A process forked
// later inherits them untouched, which reads as the zeroed buffers pl_init
// made in it before; pl_init keeps the sizing and the index key, per
// process. A longer transaction's bytes lie at its slot's PL_MAXIN bytes of
// pl_bigm (pl_validate refuses more), on 4 KiB pages, so a slot touches the
// pages its bytes cover, as an arena block of its own did.
fn pl_maps() -> u64 {
    if pl_raw == 0 {
        pl_raw = nd_mmap(PL_N * PL_SMALL); nd_pool_note(pl_raw, PL_N * PL_SMALL, ND_P_PL_RAW);
        pl_hash = nd_mmap(PL_N32);
        pl_from = nd_mmap(PL_N32);
        pl_nk = nd_mmap(PL_N32);
        pl_buf = nd_mmap(PL_BUFCAP);
        pl_txb = nd_mmap(PL_TXBN);
        pl_bigm = nd_mmap_4k(PL_BIGB);
        pl_w = nd_alloc(512);
        pl_env = nd_alloc(BE_SIZE);
        pl_xenv = nd_alloc(BE_SIZE);
        pl_msg = nd_alloc(4096);
        plf_nk = nd_alloc(32);
    }
    return 0;
}
const PL_BIGB = 68719476736;       // PL_N x PL_MAXIN

// The pool's buffers as spans (pl_maps maps each once; 0 before it halts).
@halts("unreviewed") @span(return, 512) fn pl_wp() -> u64 {
    if pl_w == 0 { exit(99); }
    return pl_w;
}
@halts("unreviewed") @span(return, 4096) fn pl_msgp() -> u64 {
    if pl_msg == 0 { exit(99); }
    return pl_msg;
}
@halts("unreviewed") @span(return, PL_TXBN) fn pl_txbp() -> u64 {
    if pl_txb == 0 { exit(99); }
    return pl_txb;
}
// The block builder's and recovery's hooks: node/val_rpc.tl's in the validator
// build (@legacy, not checked yet), node/rpc_sink_none.tl's elsewhere: one
// audited forwarder each until val_rpc.tl is checked.

@halts("unreviewed") @span(return, PL_BUFCAP) fn pl_bufp() -> u64 {
    if pl_buf == 0 { exit(99); }
    return pl_buf;
}
@halts("unreviewed") @span(return, BE_SIZE) fn pl_envp() -> u64 {
    if pl_env == 0 { exit(99); }
    return pl_env;
}
@halts("unreviewed") @span(return, BE_SIZE) fn pl_xenvp() -> u64 {
    if pl_xenv == 0 { exit(99); }
    return pl_xenv;
}
@halts("unreviewed") @span(return, 32) fn plf_nkp() -> u64 {
    if plf_nk == 0 { exit(99); }
    return plf_nk;
}
// Word off of the head block's env (pl_env), and of the validation env.
@halts("unreviewed") fn pl_envw(off: u64) -> u64 {
    if off > BE_SIZE - 8 { exit(99); }
    return load64(mem_sl(pl_envp(), BE_SIZE, off, 8));
}

// The env's hardfork ordinal (imp_hf_at's); on Hardfork's gate list.
@expand fn pl_env_hf() -> Hardfork { return Hardfork(pl_envw(BE_HARDFORK)); }
@halts("unreviewed") fn pl_xenv_set(off: u64, v: u64) -> u64 {
    if off > BE_SIZE - 8 { exit(99); }
    store64(mem_sl(pl_xenvp(), BE_SIZE, off, 8), v);
    return 0;
}
// Entry i's hash, sender (32, 20 used) and nonce key (i < PL_N, else a halt).
const PL_N32 = 16777216;           // PL_N x 32
@halts("unreviewed") @span(return, 32) fn pl_hashp(i: u64) -> u64 {
    if pl_hash == 0 || i >= PL_N { exit(99); }
    return pl_hash + 32 * i;
}
@halts("unreviewed") @span(return, 32) fn pl_fromp(i: u64) -> u64 {
    if pl_from == 0 || i >= PL_N { exit(99); }
    return pl_from + 32 * i;
}
@halts("unreviewed") @span(return, 32) fn pl_nkp(i: u64) -> u64 {
    if pl_nk == 0 || i >= PL_N { exit(99); }
    return pl_nk + 32 * i;
}
// Cell i of key table w (0 pl_hx, 1 pl_sx, 2 pl_ax; PL_HN cells each).
const PL_HB = 8388608;             // PL_HN x 8
@halts("unreviewed") fn pl_cell(w: u64, i: u64) -> u64 {
    if i >= PL_HN { exit(99); }
    return load64(pl_tab(w) + 8 * i);
}
@halts("unreviewed") fn pl_cell_set(w: u64, i: u64, v: u64) -> u64 {
    if i >= PL_HN { exit(99); }
    store64(pl_tab(w) + 8 * i, v);
    return 0;
}

@total @span(return, 32) @pre(k <= 15) fn pl_tw(k: u64) -> u64 {
    return mem_sl(pl_wp(), 512, 32 * k, 32);
}

// The head block's env into pl_env (the Rust pool validates in the tip
// header's env): import.tl's imp_block_env over the stored head, imp_env
// and if_state_hf left as they were. 0 ok.
var pl_envsave: u64;
var pl_env_n: u64;                 // rpc_n_blocks + 1 and rs_head + 1 when pl_env was read
var pl_env_h: u64;
// pl_head_env's saved env, on first use (made at startup by
// node/val_glue.tl nd_warm).
@total fn pl_envsave_buf() -> u64 {
    if pl_envsave == 0 {
        pl_envsave = nd_alloc(BE_SIZE);
    }
    return 0;
}

fn pl_head_env() -> u64 {
    pl_envsave_buf();
    let s = rs_slot(rs_head);
    if rs_have == 0 || s == RS_NONE {
        return 1;
    }
    // the same head as last time: its env is pl_env already
    if pl_env_n == wadd(rpc_n_blocks, 1) && pl_env_h == wadd(rs_head, 1) {
        return 0;
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return 1;
    }
    mem_copy(pl_envsave, imp_env, BE_SIZE);
    let hf = if_state_hf;
    imp_block_env(fld(rpc_root, 0));
    mem_copy(pl_env, imp_env, BE_SIZE);
    mem_copy(imp_env, pl_envsave, BE_SIZE);
    if_state_hf = hf;
    rs_pool_release();
    pl_env_n = wadd(rpc_n_blocks, 1);
    pl_env_h = wadd(rs_head, 1);
    return 0;
}

// ---- message writer ----------------------------------------------------------
@total fn pl_m_reset() -> u64 {
    pl_mn = 0;
    return 0;
}

@total fn pl_m_b(c: u64) -> u64 {
    let n = pl_mn;
    if n < 4096 {
        store8(mem_sl(pl_msgp(), 4096, n, 1), c & 255);
        pl_mn = n + 1;
    }
    return 0;
}

// The zero-terminated literal s (sn bytes at most).
@total @span(s, sn) fn pl_m_lit(s: u64, sn: u64) -> u64 {
    let i = 0;
    while i < sn && i < 4096 && load8(s + i) != 0 fuel 4096 {
        pl_m_b(load8(s + i));
        i = i + 1;
    }
    return 0;
}

fn pl_m_dec(v: u64) -> u64 {
    let p = 1;
    let d = 0;
    while d < 19 && p <= v / 10 fuel 19 {
        d = d + 1;
        p = p * 10;
    }
    d = 0;
    while d < 20 && p > 0 fuel 20 {
        d = d + 1;
        pl_m_b('0' + v / p % 10);
        p = p / 10;
    }
    return 0;
}

// A 32-byte big-endian word in decimal.
var pl_dd: [u8; 80];
fn pl_m_dec256(p: u64) -> u64 {
    let t = pl_tw(15);
    mem_copy(t, p, 32);
    let k = 0;
    while k < 80 fuel 80 {
        let z = 1;
        let j = 0;
        while j < 32 fuel 32 {
            if load8(t + j) != 0 {
                z = 0;
                break;
            }
            j = j + 1;
        }
        if z == 1 && k > 0 {
            break;
        }
        let rem = 0;
        j = 0;
        while j < 32 fuel 32 {
            let cur = rem * 256 + load8(t + j);
            store8(t + j, cur / 10);
            rem = cur % 10;
            j = j + 1;
        }
        pl_dd[k] = '0' + rem;
        k = k + 1;
    }
    while k > 0 fuel 80 {
        k = k - 1;
        pl_m_b(pl_dd[k]);
    }
    return 0;
}


@span(p, n) @pre(n <= 4096) fn pl_m_hex(p: u64, n: u64) -> u64 {
    pl_m_b('0');
    pl_m_b('x');
    let i = 0;
    while i < n fuel 4096 {
        pl_m_b(hex_nib(load8(p + i) >> 4));
        pl_m_b(hex_nib(load8(p + i) & 15));
        i = i + 1;
    }
    return 0;
}

// -32000 (neg code) with the message buffer.
fn pl_fail_msg(code: u64) -> u64 {
    let n = pl_mn;
    if n > 4096 {
        n = 4096;
    }
    return rpc_fail_buf(1, code, pl_msgp(), n);
}

// ---- decoding ------------------------------------------------------------------

// The n request bytes at pl_buf as one transaction in a codec pool slot
// (POOL when they are not exactly one).
fn pl_decode(n: u64) -> u64 {
    if n == 0 {
        return POOL;
    }
    if n > PL_BUFCAP {
        return POOL;
    }
    let b = pl_bufp();
    let x = pl_txbp();
    let b0 = load8(b);
    let s = 16;
    let tot = n;
    if b0 >= 0xc0 {
        if rlp_list(b, wadd(b, n)) != 0 || rd_end != wadd(b, n) {
            return POOL;
        }
        mem_copy(mem_sl(x, PL_TXBN, 16, n), b, n);
    } else {
        if b0 >= 0x80 || n < 2 {
            return POOL;
        }
        if rlp_list(wadd(b, 1), wadd(b, n)) != 0 || rd_end != wadd(b, n) {
            return POOL;
        }
        mem_copy(mem_sl(x, PL_TXBN, 16, n), b, n);
        if n <= 55 {
            store8(mem_sl(x, PL_TXBN, 15, 1), 0x80 + n);
            s = 15;
        } else {
            let nl = be_len(n);
            if nl > 8 || nl == 0 {
                return POOL;                // never: n < 2^64 takes 1..8 bytes
            }
            store8(mem_sl(x, PL_TXBN, 15 - nl, 1), 0x80 + 55 + nl);
            let j = nl;
            while j > 0 fuel 8 {
                j = j - 1;
                store8(mem_sl(x, PL_TXBN, 15 - j, 1), (n >> (8 * j)) & 255);
            }
            s = 15 - nl;
        }
        tot = n + 16 - s;
    }
    let t = pool_alloc(1);
    if t >= POOL {
        return POOL;
    }
    codec_err = 0;
    if s > 16 || tot > PL_TXBN - s {
        return POOL;                 // never: tot <= PL_BUFCAP + 15 from s <= 16
    }
    let tl = tot;
    let tp = mem_sl(x, PL_TXBN, s, tl);
    if dec_tx(DEC_DEP, t, tp, tl) != 0 {
        return POOL;
    }
    return t;
}

fn pl_u64f(f: u64) -> u64 {
    // a FieldKind.Uint field as u64, saturated
    let n = pool_l(f);
    if n > 32 {
        return 18446744073709551615;    // never: a FieldKind.Uint field is at most 32 bytes
    }
    let p = pool_span(f, n);
    let v = 0;
    let i = 0;
    while i < n fuel 32 {
        if v > 72057594037927935 {
            return 18446744073709551615;
        }
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// The intrinsic gas of a non-0x76 transaction t (exec/tx.tl's rule,
// counted before the fee token is resolved, as the Rust pool's validate_tx
// checks it first) into pl_ireq and its floor into pl_freq.
@total fn pl_intrinsic(t: u64) -> u64 {
    let s = pool_v(t);
    let ty = TxType(pool_o(t));
    let df = fld(s, 5);
    let tf = fld(s, 3);
    let al = 0;
    let au = 0;
    if ty == TxType.Eip2930 {
        df = fld(s, 6);
        tf = fld(s, 4);
        al = fld(s, 7);
    } else if ty != TxType.Legacy {
        df = fld(s, 7);
        tf = fld(s, 5);
        al = fld(s, 8);
        if ty == TxType.Eip7702 {
            au = fld(s, 9);
        }
    }
    // every list below is shorter than the transaction, which pl_validate
    // holds to PL_MAXIN bytes
    let n = pool_l(df);
    let zeros = 0;
    if n <= PL_MAXIN {
        let d = pool_span(df, n);
        let i = 0;
        while i < n fuel PL_MAXIN {
            if load8(d + i) == 0 {
                zeros = wadd(zeros, 1);
            }
            i = i + 1;
        }
    }
    let nz = 0;
    if n > zeros {
        nz = n - zeros;
    }
    let g = wadd(gp(GP_TX), wadd(wmul(gp(GP_TX_DATA_ZERO), zeros), wmul(gp(GP_TX_DATA_NONZERO), nz)));
    if pool_l(tf) == 0 {
        g = wadd(g, wadd(gp(GP_TX_CREATE), wmul(gp(GP_INITCODE_WORD), wadd(n, 31) / 32)));
    }
    if al != 0 {
        let na = pool_l(al);
        let k = 0;
        while k < na && k < PL_MAXIN fuel PL_MAXIN {
            let it = wadd(pool_v(al), k);
            g = wadd(g, wadd(gp(GP_TX_ACCESS_ADDR), wmul(gp(GP_TX_ACCESS_KEY), pool_l(fld(it, 1)))));
            k = k + 1;
        }
    }
    let newacc = 0;
    if plf_nonce == 0 {
        newacc = 1;
    }
    if au != 0 {
        let nu = pool_l(au);
        g = wadd(g, wmul(gp(GP_AUTH_EMPTY), nu));
        let k2 = 0;
        while k2 < nu && k2 < PL_MAXIN fuel PL_MAXIN {
            if pool_v(fld(wadd(pool_v(au), k2), 2)) == 0 {
                newacc = wadd(newacc, 1);
            }
            k2 = k2 + 1;
        }
    }
    if fork_at(na_tempo(pl_env_hf()), Fork.T1) {
        g = wadd(g, wmul(gp(GP_NEW_ACCOUNT), newacc));
    }
    pl_ireq = g;
    pl_freq = 0;
    if gp(GP_TX_FLOOR_PER_TOKEN) != 0 {
        pl_freq = wadd(gp(GP_TX), wmul(gp(GP_TX_FLOOR_PER_TOKEN), wadd(zeros, wmul(4, nz))));
    }
    return 0;
}

// Fields of the decoded transaction t into plf_*.
@unspecced("plf_nonce is decoded from the transaction RLP: no term names a decoded field") fn pl_fields(t: u64) -> u64 {
    let s = pool_v(t);
    let ty = TxType(pool_o(t));
    plf_kind = NonceKind.Proto;
    plf_vb = 0;
    plf_va = 0;
    plf_ncalls = 0;
    plf_has_chain = 1;
    plf_mp = 0;
    pl_has_value = 0;
    if ty == TxType.Legacy {
        pl_has_value = pool_l(fld(s, 4)) != 0;
    } else if ty == TxType.Eip2930 {
        pl_has_value = pool_l(fld(s, 5)) != 0;
    } else if ty != TxType.Tempo {
        pl_has_value = pool_l(fld(s, 6)) != 0;
    }
    let nk = plf_nkp();
    store64(nk, 0);
    store64(nk + 8, 0);
    store64(nk + 16, 0);
    store64(nk + 24, 0);
    if ty == TxType.Legacy {
        plf_nonce = pool_v(fld(s, 0));
        plf_mf = pl_u64f(fld(s, 1));
        plf_gas = pool_v(fld(s, 2));
        let v = pool_v(fld(s, 6));
        plf_has_chain = 0;
        if v >= 35 {
            plf_has_chain = 1;
            plf_chain = (v - 35) / 2;
        }
        return 0;
    }
    plf_chain = pool_v(fld(s, 0));
    if ty == TxType.Eip2930 {
        plf_nonce = pool_v(fld(s, 1));
        plf_mf = pl_u64f(fld(s, 2));
        plf_gas = pool_v(fld(s, 3));
        return 0;
    }
    if ty == TxType.Tempo {
        plf_mp = pl_u64f(fld(s, 1));
        plf_mf = pl_u64f(fld(s, 2));
        plf_gas = pool_v(fld(s, 3));
        plf_ncalls = pool_l(fld(s, 4));
        pad32(fld(s, 6), plf_nkp());
        plf_nonce = pool_v(fld(s, 7));
        plf_vb = pool_v(fld(s, 8));
        plf_va = pool_v(fld(s, 9));
        // the nonce key all zero bytes (z) or all 255 (all), a word at a time
        let w0 = load64(nk);
        let w1 = load64(nk + 8);
        let w2 = load64(nk + 16);
        let w3 = load64(nk + 24);
        let z = 0;
        if (w0 | w1 | w2 | w3) == 0 {
            z = 1;
        }
        let all = 0;
        if (w0 & w1 & w2 & w3) == 18446744073709551615 {
            all = 1;
        }
        if all == 1 {
            plf_kind = NonceKind.Expiring;
        } else if z == 0 {
            plf_kind = NonceKind.TwoD;
        }
        return 0;
    }
    // 1559, 7702
    plf_nonce = pool_v(fld(s, 1));
    plf_mp = pl_u64f(fld(s, 2));
    plf_mf = pl_u64f(fld(s, 3));
    plf_gas = pool_v(fld(s, 4));
    return 0;
}

// ---- state ---------------------------------------------------------------------

// The 2D nonce slot of (a20, key32) at NonceManager into out32: nonces[a][k]
// at slot 0, keccak256(k . keccak256(a . 0)).
var pl_nsb: [u8; 64];
@total fn pl_nonce_slot(out32: u64, a20: u64, key32: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        pl_nsb[i] = 0;
        i = i + 1;
    }
    mem_copy(bufaddr(pl_nsb) + 12, a20, 20);
    keccak256(bufaddr(pl_nsb), 64, bufaddr(pl_nsb) + 32);
    mem_copy(bufaddr(pl_nsb), key32, 32);
    keccak256(bufaddr(pl_nsb), 64, out32);
    return 0;
}

var pl_na: [u8; 32];
@total fn pl_nonce_addr() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        pl_na[i] = 0;
        i = i + 1;
    }
    mem_copy(bufaddr(pl_na), bufaddr(pm_nonce_addr), 5);
    return bufaddr(pl_na);
}

// The head state's nonce for (a20, kind, key32): the account nonce, or the
// 2D key's.
fn pl_state_nonce(a20: u64, kind: NonceKind, key32: u64) -> Nonce {
    if kind == NonceKind.TwoD {
        let sl = pl_tw(12);
        pl_nonce_slot(sl, a20, key32);
        if state_sload(pl_nonce_addr(), sl, pl_tw(13)) != IfRes.Ok {
            return 0;
        }
        return hd_be64(pl_tw(13));
    }
    state_account(a20, pl_tw(10), pl_tw(11));
    return if_nonce;
}

// ---- validation ----------------------------------------------------------------

var pl_txerr: TxErr;
var pl_inv: u64;
var pl_bal: u64;                   // 32
var pl_ch: u64;                    // 32
@halts("unreviewed") @span(return, 32) fn pl_balp() -> u64 {
    if pl_bal == 0 { exit(99); }
    return pl_bal;
}
@halts("unreviewed") @span(return, 32) fn pl_chp() -> u64 {
    if pl_ch == 0 { exit(99); }
    return pl_ch;
}

// Checks the decoded tx t from a20 on a block opened over the head state
// and drops it: handler.tl's checks before the calls (intrinsic gas, gas
// limit, fees, fee token and the fee payer's balance, keychain, nonce
// rules), then IfRes.Ok without running the calls (hd_vonly / tz_vonly), as
// the Rust pool validates with state reads and no EVM; TL_POOL_EXEC=1 runs
// the whole transaction as before. IfRes.Ok, IfRes.Invalid (pl_txerr / pl_inv) or
// IfRes.Unavailable.
// pl_exec's account words, on first use (node/val_glue.tl nd_warm makes
// them at startup).
@total fn pl_exec_bufs() -> u64 {
    if pl_bal == 0 {
        pl_bal = nd_alloc(32);
        pl_ch = nd_alloc(32);
    }
    return 0;
}

fn pl_exec(t: u64, a20: u64) -> u64 {
    pl_exec_bufs();
    pl_txerr = TxErr.None;
    pl_inv = 0;
    // the common 0x76 shape: accepted without the block when node/adm_fast.tl can tell
    if af_admit(t, a20, pl_envp(), pl_xmode, pl_env_n, pl_env_h) == 1 { return IfRes.Ok; }
    if state_begin_block(wadd(pl_envw(BE_NUMBER), 1), 0) != IfRes.Ok {   // 0: no parent root to check (bk_state_begin_block)
        return IfRes.Unavailable;
    }
    mem_copy(pl_xenv, pl_env, BE_SIZE);
    pl_xenv_set(BE_BASE_FEE, 0);
    if exec_block_begin(pl_xenvp()) != IfRes.Ok {
        state_abort();
        return IfRes.Unavailable;
    }
    gas_set_fork(FORK_OSAKA, na_tempo(hf_load(mem_sl(pl_xenvp(), BE_SIZE, BE_HARDFORK, 8))));
    // the transaction's nonce stands in for the state's (the pool takes
    // nonce gaps, and nonce too low is checked after)
    if plf_kind == NonceKind.TwoD {
        let sl = pl_tw(12);
        pl_nonce_slot(sl, a20, plf_nk);
        let v = pl_tw(13);
        let i = 0;
        while i < 32 fuel 32 {
            store8(v + i, 0);
            i = i + 1;
        }
        i = 0;
        while i < 8 fuel 8 {
            store8(v + 24 + i, (plf_nonce >> (56 - 8 * i)) & 255);
            i = i + 1;
        }
        state_sstore(pl_nonce_addr(), sl, v);
    } else if plf_kind == NonceKind.Proto {
        state_account(a20, pl_balp(), pl_chp());
        state_set_account(a20, plf_nonce, pl_balp(), pl_chp());
    }
    let q = if_txquiet;
    if_txquiet = 1;
    // validation only unless TL_POOL_EXEC=1: the checks up to the fee
    // collection and the nonce, not the calls (the block builder runs them)
    af_pre(pl_xmode);
    let r = exec_tx(t, a20, pl_xenvp());
    hd_vonly = 0;
    tz_vonly = 0;
    if_txquiet = q;
    pl_txerr = na_txerr;
    pl_inv = hd_inv_last;
    state_abort();
    return r;
}

var pm_ft1: [u8; 16] = "fee token ";
var pm_ft2: [u8; 64] = " is not a TIP-20 token; fee tokens must be TIP-20 tokens";
var pm_ft3: [u8; 24] = " uses currency \"";
var pm_ft4: [u8; 64] = "\"; fee tokens must be USD-denominated TIP-20 tokens";
var pm_fj1: [u8; 48] = "{\"name\":\"FeeTokenNotTip20Error\",\"token\":\"";
var pm_fj2: [u8; 32] = "{\"currency\":\"\",\"name\":\"";
var pm_fj3: [u8; 48] = "FeeTokenNotUsdError\",\"token\":\"";
var pm_fj4: [u8; 4] = "\"}";

// The pl_cs checksum form of a20 into the message.
@span(a20, 20) fn pl_m_cs(a20: u64) -> u64 {
    pl_checksum(a20);
    let i = 0;
    while i < 42 fuel 42 {
        pl_m_b(pl_cs[i]);
        i = i + 1;
    }
    return 0;
}

// handler.tl hd_fee_check's rejection (hd_fc_last) as tempo's RPC errors:
// FeeTokenNotTip20 / FeeTokenNotUsdCurrency (-32003 with data; the currency
// written is the empty one of a token never created) and the fee payer's
// balance below max_fee (InsufficientFunds in fee token units).
fn pl_fee_err() -> u64 {
    pl_m_reset();
    if hd_fc_last == 1 || hd_fc_last == 2 {
        pl_m_lit(bufaddr(pm_ft1), 16);
        pl_m_cs(hd_ftok());
        if hd_fc_last == 1 {
            pl_m_lit(bufaddr(pm_ft2), 64);
        } else {
            pl_m_lit(bufaddr(pm_ft3), 24);
            pl_m_lit(bufaddr(pm_ft4), 64);
        }
        pl_fail_msg(32003);
        pl_m_reset();
        if hd_fc_last == 1 {
            pl_m_lit(bufaddr(pm_fj1), 48);
        } else {
            pl_m_lit(bufaddr(pm_fj2), 32);
            pl_m_lit(bufaddr(pm_fj3), 48);
        }
        pl_m_cs(hd_ftok());
        pl_m_lit(bufaddr(pm_fj4), 4);
        rpc_set_data_json(pl_msg, pl_mn);
        return 1;
    }
    // balances[payer] at slot 9 of the fee token
    let i = 0;
    while i < 64 fuel 64 {
        pl_nsb[i] = 0;
        i = i + 1;
    }
    mem_copy(bufaddr(pl_nsb) + 12, hd_fee_payer, 20);
    pl_nsb[63] = 9;
    keccak256(bufaddr(pl_nsb), 64, pl_tw(12));
    let b = pl_tw(13);
    i = 0;
    while i < 32 fuel 32 {
        store8(b + i, 0);
        i = i + 1;
    }
    state_sload(hd_ftok(), pl_tw(12), b);
    // max_fee = ceil(gas * max_fee_per_gas / 10^12), in 32-byte words
    let g = pl_tw(5);
    let m = pl_tw(6);
    let p = pl_tw(7);
    w_set64(g, plf_gas);
    w_set64(m, plf_mf);
    w_mul(p, g, m);
    w_set64(g, 999999999999);
    w_add(p, p, g);
    w_set64(g, 1000000000000);
    w_div(p, p, g);
    w_to_be(pl_tw(8), 0, p);
    pl_m_lit(bufaddr(pm_funds1), 64);
    pl_m_dec256(b);
    pl_m_lit(bufaddr(pm_funds2), 8);
    pl_m_dec256(pl_tw(8));
    return pl_fail_msg(32003);
}

var pm_aavalue: [u8; 56] = "value transfer in Tempo Transaction not allowed";
var pm_vbreq: [u8; 64] = "expiring nonce transaction requires valid_before to be set";
var pm_ex0: [u8; 24] = "nonce manager error: ";
var pm_ex1: [u8; 56] = "expiring nonce transaction expired: valid_before (";
var pm_ex2: [u8; 32] = ") <= block timestamp (";
var pm_ex3: [u8; 32] = "expiring nonce valid_before (";
var pm_ex4: [u8; 48] = ") too far in the future: must be within ";
var pm_ex5: [u8; 32] = "s of block timestamp (";
var pm_ex6: [u8; 24] = "), max allowed is ";
var pm_replay: [u8; 48] = "expiring nonce transaction already included";

// handler.rs check_and_mark_expiring_nonce's errors at the head block's
// timestamp (a 30 s window before T11, 300 s from it).
fn pl_fail_expiring() -> u64 {
    let now = pl_envw(BE_TIMESTAMP);
    let maxs = 30;
    if fork_at(na_tempo(pl_env_hf()), Fork.T11) {
        maxs = 300;
    }
    pl_m_reset();
    if plf_vb <= now {
        pl_m_lit(bufaddr(pm_ex0), 24);
        pl_m_lit(bufaddr(pm_ex1), 56);
        pl_m_dec(plf_vb);
        pl_m_lit(bufaddr(pm_ex2), 32);
        pl_m_dec(now);
        pl_m_b(')');
    } else if plf_vb > wadd(now, maxs) {
        pl_m_lit(bufaddr(pm_ex0), 24);
        pl_m_lit(bufaddr(pm_ex3), 32);
        pl_m_dec(plf_vb);
        pl_m_lit(bufaddr(pm_ex4), 48);
        pl_m_dec(maxs);
        pl_m_lit(bufaddr(pm_ex5), 32);
        pl_m_dec(now);
        pl_m_lit(bufaddr(pm_ex6), 24);
        pl_m_dec(wadd(now, maxs));
    } else {
        pl_m_lit(bufaddr(pm_replay), 48);
    }
    return pl_fail_msg(32000);
}

// The error of an invalid execution, as the Rust pool words it.
fn pl_exec_err() -> u64 {
    pl_m_reset();
    if TxType(pool_o(pl_t)) == TxType.Tempo {
        if pl_inv == 31 || pl_inv == 13 {
            return pl_fee_err();
        }
        if pl_inv == 10 {
            pl_m_lit(bufaddr(pm_intr), 40);
            pl_m_dec(hd_intr_req);
            pl_m_lit(bufaddr(pm_got), 8);
            pl_m_dec(plf_gas);
            return pl_fail_msg(32000);
        }
        if pl_inv == 7 {
            pl_m_lit(bufaddr(pm_aavalue), 56);
            return pl_fail_msg(32000);
        }
        if pl_inv == 16 {
            pl_m_lit(bufaddr(pm_vbreq), 64);
            return pl_fail_msg(32000);
        }
        if pl_inv == 17 {
            return pl_fail_expiring();
        }
        pl_m_lit(bufaddr(pm_rejected), 24);
        return pl_fail_msg(32000);
    }
    if pl_txerr == TxErr.IntrinsicGas {
        if pl_ireq > plf_gas {
            pl_m_lit(bufaddr(pm_intr), 40);
            pl_m_dec(pl_ireq);
        } else {
            pl_m_lit(bufaddr(pm_floor), 40);
            pl_m_dec(pl_freq);
        }
        pl_m_lit(bufaddr(pm_got), 8);
        pl_m_dec(plf_gas);
        return pl_fail_msg(32000);
    }
    if pl_txerr == TxErr.Gaslimit {
        pl_m_lit(bufaddr(pm_cap), 32);
        pl_m_dec(plf_gas);
        if plf_gas > pl_envw(BE_GAS_LIMIT) && gp(GP_TX_GAS_CAP) == 0 {
            pl_m_lit(bufaddr(pm_blk), 32);
            pl_m_dec(pl_envw(BE_GAS_LIMIT));
        } else {
            pl_m_lit(bufaddr(pm_capb), 16);
            pl_m_dec(gp(GP_TX_GAS_CAP));
        }
        return pl_fail_msg(32000);
    }
    if pl_txerr == TxErr.Fee {
        pl_m_lit(bufaddr(pm_tip), 40);
        return pl_fail_msg(32000);
    }
    if pl_txerr == TxErr.SenderCode {
        pl_m_lit(bufaddr(pm_eoa), 24);
        return pl_fail_msg(32000);
    }
    if pl_txerr == TxErr.Other && pl_has_value == 1 {
        pl_m_lit(bufaddr(pm_value), 32);
        return pl_fail_msg(32000);
    }
    if hd_fc_last != 0 {
        return pl_fee_err();
    }
    pl_m_lit(bufaddr(pm_rejected), 24);
    return pl_fail_msg(32003);
}

var pl_t: u64;
var pl_from20: [u8; 32];

// Validates the decoded tx pl_t of n bytes from pl_from20; 0 admitted (by
// validation), else the error is set.
// Tempo's pool-only limits on a 0x76 transaction's fields (validator.rs
// ensure_authorization_list_size, ensure_aa_field_limits), in its order;
// writes the message and returns 1 when one is exceeded.
const PL_MAX_AUTHS = 16;
const PL_MAX_CALLS = 32;
const PL_MAX_CALL_IN = 131072;
const PL_MAX_AL = 256;
const PL_MAX_AL_KEYS = 256;
const PL_MAX_AL_TOTAL = 2048;
const PL_VA_MAX = 120;              // DEFAULT_AA_VALID_AFTER_MAX_SECS
var pm_auths: [u8; 48] = "Too many authorizations in AA transaction: ";
var pm_calls: [u8; 40] = "Too many calls in AA transaction: ";
var pm_exceeds: [u8; 32] = " exceeds maximum allowed ";
var pm_cin: [u8; 24] = "Call input size ";
var pm_cin2: [u8; 24] = " bytes (call index: ";
var pm_alacc: [u8; 40] = "Too many access list accounts: ";
var pm_alkey: [u8; 48] = "Too many storage keys in access list entry ";
var pm_altot: [u8; 56] = "Too many total storage keys in access list: ";
var pm_va1: [u8; 16] = "'valid_after' ";
var pm_va2: [u8; 48] = " is too far in the future (max allowed: ";
@span(a, an) fn pl_lim_msg(a: u64, an: u64, count: u64, mx: u64) -> u64 {
    pl_m_reset();
    pl_m_lit(a, an);
    pl_m_dec(count);
    pl_m_lit(bufaddr(pm_exceeds), 32);
    pl_m_dec(mx);
    return 1;
}

fn pl_aa_limits(s: u64) -> u64 {
    let na = pool_l(fld(s, T_AUTHS));
    if na > PL_MAX_AUTHS {
        return pl_lim_msg(bufaddr(pm_auths), 48, na, PL_MAX_AUTHS);
    }
    let calls = fld(s, 4);
    let nc = pool_l(calls);
    if nc > PL_MAX_CALLS {
        return pl_lim_msg(bufaddr(pm_calls), 40, nc, PL_MAX_CALLS);
    }
    let k = 0;
    while k < nc fuel PL_MAX_CALLS {
        let ci = pool_l(fld(fld(calls, k), 2));
        if ci > PL_MAX_CALL_IN {
            pl_m_reset();
            pl_m_lit(bufaddr(pm_cin), 24);
            pl_m_dec(ci);
            pl_m_lit(bufaddr(pm_exceeds), 32);
            pl_m_dec(PL_MAX_CALL_IN);
            pl_m_lit(bufaddr(pm_cin2), 24);
            pl_m_dec(k);
            pl_m_lit(bufaddr(pm_close), 4);
            return 1;
        }
        k = k + 1;
    }
    let al = fld(s, 5);
    let nal = pool_l(al);
    if nal > PL_MAX_AL {
        return pl_lim_msg(bufaddr(pm_alacc), 40, nal, PL_MAX_AL);
    }
    let tot = 0;
    k = 0;
    while k < nal fuel PL_MAX_AL {
        let nk = pool_l(fld(fld(al, k), 1));
        if nk > PL_MAX_AL_KEYS {
            pl_m_reset();
            pl_m_lit(bufaddr(pm_alkey), 48);
            pl_m_dec(k);
            pl_m_b(':');
            pl_m_b(' ');
            pl_m_dec(nk);
            pl_m_lit(bufaddr(pm_exceeds), 32);
            pl_m_dec(PL_MAX_AL_KEYS);
            return 1;
        }
        tot = wadd(tot, nk);
        k = k + 1;
    }
    if tot > PL_MAX_AL_TOTAL {
        return pl_lim_msg(bufaddr(pm_altot), 56, tot, PL_MAX_AL_TOTAL);
    }
    return 0;
}

fn pl_validate(n: u64) -> u64 {
    let t = pl_t;
    let s = pool_v(t);
    let ty = TxType(pool_o(t));
    pl_fields(t);
    if ty == TxType.Legacy && pool_l(fld(s, 7)) == 0 && pool_l(fld(s, 8)) == 0 {
        return rpc_fail(1, 32003, pm_type, 32);
    }
    if n > PL_MAXIN {
        pl_m_reset();
        pl_m_lit(bufaddr(pm_over), 40);
        pl_m_dec(n);
        pl_m_lit(bufaddr(pm_limit), 16);
        pl_m_dec(PL_MAXIN);
        return pl_fail_msg(32000);
    }
    if ty == TxType.Tempo && pl_aa_limits(s) != 0 {
        return pl_fail_msg(32000);
    }
    if ty == TxType.Tempo && plf_vb != 0 {
        let ts = pl_envw(BE_TIMESTAMP);
        if plf_vb <= wadd(ts, 3) {
            pl_m_reset();
            pl_m_lit(bufaddr(pm_vb1), 16);
            pl_m_dec(plf_vb);
            pl_m_lit(bufaddr(pm_vb2), 64);
            pl_m_dec(wadd(ts, 3));
            pl_m_lit(bufaddr(pm_close), 4);
            return pl_fail_msg(32000);
        }
    }
    // valid_after at most PL_VA_MAX s past the wall clock (not the tip: a
    // lagging node must not refuse what will soon be valid)
    if ty == TxType.Tempo && plf_va != 0 {
        let mx = fol_now_us() / 1000000 + PL_VA_MAX;
        if plf_va > mx {
            pl_m_reset();
            pl_m_lit(bufaddr(pm_va1), 16);
            pl_m_dec(plf_va);
            pl_m_lit(bufaddr(pm_va2), 48);
            pl_m_dec(mx);
            pl_m_lit(bufaddr(pm_close), 4);
            return pl_fail_msg(32000);
        }
    }
    if plf_has_chain == 1 && plf_chain != pl_envw(BE_CHAIN_ID) {
        pl_m_reset();
        pl_m_lit(bufaddr(pm_chain), 40);
        pl_m_dec(pl_envw(BE_CHAIN_ID));
        pl_m_lit(bufaddr(pm_got), 8);
        pl_m_dec(plf_chain);
        return pl_fail_msg(32000);
    }
    // a fee cap under the base fee's floor (import.tl T7_FEE_FLOOR: no
    // block's base fee is lower) never fits a block: refused, as the
    // reference pool refuses it (its minimum fee cap), instead of pooled
    if plf_mf < PL_FEE_FLOOR {
        pl_m_reset();
        pl_m_lit(bufaddr(pm_fcap), 48);
        pl_m_dec(plf_mf);
        pl_m_lit(bufaddr(pm_fbase), 16);
        pl_m_dec(PL_FEE_FLOOR);
        return pl_fail_msg(32000);
    }
    if ty != TxType.Tempo {
        gas_set_fork(FORK_OSAKA, na_tempo(pl_env_hf()));
        pl_intrinsic(t);
        if plf_gas < pl_ireq || plf_gas < pl_freq {
            pl_m_reset();
            if plf_gas < pl_ireq {
                pl_m_lit(bufaddr(pm_intr), 40);
                pl_m_dec(pl_ireq);
            } else {
                pl_m_lit(bufaddr(pm_floor), 40);
                pl_m_dec(pl_freq);
            }
            pl_m_lit(bufaddr(pm_got), 8);
            pl_m_dec(plf_gas);
            return pl_fail_msg(32000);
        }
    }
    let r = pl_exec(t, bufaddr(pl_from20));
    if r == IfRes.Unavailable {
        return rpc_fail(1, 32000, pm_nostate, 24);
    }
    if r != IfRes.Ok {
        return pl_exec_err();
    }
    pl_vsn = 0;
    if plf_kind != NonceKind.Expiring {
        let sn = pl_state_nonce(bufaddr(pl_from20), plf_kind, plf_nkp());
        pl_vsn = sn;
        if plf_nonce < sn {
            pl_m_reset();
            pl_m_lit(bufaddr(pm_low), 32);
            pl_m_dec(sn);
            pl_m_lit(bufaddr(pm_txn), 16);
            pl_m_dec(plf_nonce);
            return pl_fail_msg(32000);
        }
    }
    return 0;
}

// ---- the store -----------------------------------------------------------------
//
// Lookups are hash tables of slot + 1 (linear probing, deletion by backward
// shift, as node/mempool.tl's): pl_hx by transaction hash, pl_sx by sender,
// nonce kind, nonce key and nonce, and pl_ax by sender to the first of the
// sender's entries, which are linked (pl_anx / pl_apv). Free slots are a
// stack. So admitting a transaction, dropping one a block included and
// classifying a sender's nonce chains walk no other sender's entries: each
// entry keeps whether its nonce chain from the head state is complete
// (pl_cc), set as it is admitted from the entry before it and carried to
// the ones after it, and a block classifies again only its senders' entries
// (and every entry's subpool when the base fee moved, which reads no state).
// The pending and queued subpools have caps of their own (pl_init), and one
// at its cap makes room by evicting worse entries before it refuses a
// newcomer (the room section below).

const PL_HN = 1048576;             // index tables: 2 * PL_N cells mapped, 2 * pl_n (pl_hm + 1) used
var pl_hk: u64;                   // the index tables' key (nd_random64 at pl_init)
@keyed(pl_hk) var pl_hx: u64;                   // PL_HN cells
@keyed(pl_hk) var pl_sx: u64;                   // PL_HN cells
@keyed(pl_hk) var pl_ax: u64;                   // PL_HN cells
var pl_h64: [u64; PL_N];           // the hash's first 8 bytes
var pl_k64: [u64; PL_N];           // pl_lkey of the entry's nonce slot
var pl_a64: [u64; PL_N];           // pl_akey of its sender
var pl_anx: [u64; PL_N];           // the sender's next entry + 1, 0 none
var pl_apv: [u64; PL_N];           // and the one before it + 1
var pl_cc: [u64; PL_N];            // 1: nonces from the head state's to this one all pooled
var pl_aq: [u64; PL_N];            // on a sender's first entry: its queued entries (pl_nqueued)
var pl_gen: [u64; PL_N];           // the block pass that last classified it
var pl_tsn: [u64; PL_N];           // that pass's state nonce for it
var pl_fr: [u64; PL_N];            // free slots
@capacity(PL_N, drop) var pl_nfr: u64;
var pl_nexp: u64;                  // expiring-nonce entries
var pl_blk: u64;                   // block passes
var pl_bf: u64;                    // the head's base fee
var pl_bfset: u64;                 // 1 + the base fee the subpools were last set at
var pl_vsn: u64;                   // pl_validate: the sender's state nonce
var pl_nl: [u64; PL_N];            // entries that turned pending, to announce
@capacity(PL_N, drop) var pl_nln: u64;
var pl_gsp: [u64; PL_N];           // 1: handed to pl_sink_add as new once
var pl_n_gknown: u64;              // a peer's transaction the pool held: refused before its sender's recovery
var pl_n_gfull: u64;               // peers' transactions refused: the pool full
var pl_n_glow: u64;                // ... nonce too low (a block took it first)
var pl_n_gother: u64;              // ... anything else (already known among them)
var pl_sink_new: u64;              // 1 while pl_sink_add gets an entry that first turned pending
var pl_sink_miss: u64;             // set by a sink that could not take it (TL_SPLITVAL's full
                                   // ready ring): rpool_on_block offers it again, still new
var pl_sink_from: u64;             // and its sender (20 bytes; 0 outside pl_announce)
var pl_sink_peer: u64;             // 1 while it is the transaction a peer just sent (not gossiped back)
var pl_n_full: u64;                // refused: no room (pl_room)
var pl_loc: [u64; PL_N];           // 1: sent to this node's RPC, 0: gossiped in
var pl_gadm: u64;                  // 1 while rpool_gossip_in admits
// entries and raw bytes by subpool (0 none yet, PL_PENDING, PL_QUEUED) and
// origin: [2 * sub + loc]
var pl_cn: [u64; 6];
var pl_cb: [u64; 6];
// Subpool sub's entries and raw bytes, both origins (sub <= PL_QUEUED).
@halts("unreviewed") fn pl_scn(sub: u64) -> u64 {
    if sub > PL_QUEUED { exit(99); }
    return wadd(pl_cn[2 * sub], pl_cn[2 * sub + 1]);
}
@halts("unreviewed") fn pl_scb(sub: u64) -> u64 {
    if sub > PL_QUEUED { exit(99); }
    return wadd(pl_cb[2 * sub], pl_cb[2 * sub + 1]);
}
// The pending subpool is past its caps.
@total fn pl_pover() -> u64 {
    if pl_scn(PL_PENDING) > pl_cap_p || pl_scb(PL_PENDING) > pl_capb_p {
        return 1;
    }
    return 0;
}
var pl_kk: [u64; PL_N];            // pl_trim: candidates' keys
var pl_ks: [u64; PL_N];            // and slots
var pl_nput: u64;                  // entries put
var pl_tf_blk: [u64; 4];           // pl_trim's last failure per (sub - 1) * 2 + gossip only: pl_blk + 1
var pl_tf_put: [u64; 4];           // and pl_nput then
var pl_tf_key: [u64; 4];           // and the key it could not beat
var pl_n_evp: u64;                 // pending entries evicted to make room
var pl_n_evq: u64;                 // queued entries evicted to make room
var pl_n_cut: u64;                 // pending entries demoted by an eviction before them
var pl_n_acct: u64;                // refused: the sender's queued entries at PL_AQMAX
var pl_n_trim: u64;                // pl_trim scans
var pl_n_shed: u64;                // refused: an earlier nonce of the lane was dropped here
var pl_l64: [u64; PL_N];           // pl_lfpk of the entry's nonce lane (0 for an expiring nonce)
var pl_lfp: [u64; PL_LN];          // dropped lanes: pl_lfpk (0: none)
var pl_lnc: [u64; PL_LN];          // and the lowest nonce of it this pool dropped

// A key's home in the index tables: keyed (SipHash-1-3 under pl_hk, drawn
// once at pl_init), so the layout is not a fixed function of hashes and
// sender addresses (tl0c/det.tl's @keyed; tests/node/keyed).
@keyed(pl_hk) @total fn pl_home(k: u64) -> u64 {
    return nd_khome(pl_hk, k, PL_HN) & pl_hm;
}

@total @span(a20, 20) fn pl_akey(a20: u64) -> u64 {
    return load64(a20) ^ wmul(load64(a20 + 12), 0x9e3779b97f4a7c15);
}

@total @span(a20, 20, key32, 32) fn pl_lkey(a20: u64, kind: NonceKind, key32: u64, n: u64) -> u64 {
    let k = pl_akey(a20) ^ wmul(load64(key32) ^ load64(key32 + 8) ^ load64(key32 + 16) ^ load64(key32 + 24), 0xc2b2ae3d27d4eb4f);
    k = k ^ wmul(wadd(n, wmul(kind, 0x100000001b3)), 0xff51afd7ed558ccd);
    return k ^ (k >> 31);
}

// The key table w (0 pl_hx, 1 pl_sx, 2 pl_ax) files slot s under.
@total fn pl_skey(w: u64, s: u64) -> u64 {
    if s >= PL_N {
        return 0; // never: slots are below PL_N
    }
    if w == 0 {
        return pl_h64[s];
    }
    if w == 1 {
        return pl_k64[s];
    }
    return pl_a64[s];
}

// The index tables' key, drawn once at pl_init (per process), and the
// tables, mapped at startup (pl_static_init) or here.
@keyed(pl_hk) @total fn pl_ix_init() -> u64 {
    pl_hk = nd_random64();
    pl_ix_map();
    return 0;
}

@keyed(pl_hk) @total fn pl_ix_map() -> u64 {
    if pl_hx == 0 {
        pl_hx = nd_mmap(PL_HB);
        pl_sx = nd_mmap(PL_HB);
        pl_ax = nd_mmap(PL_HB);
    }
    return 0;
}

@keyed(pl_hk) @halts("unreviewed") @span(return, PL_HB) fn pl_tab(w: u64) -> u64 {
    if w == 0 {
        if pl_hx == 0 { exit(99); }
        return pl_hx;
    }
    if w == 1 {
        if pl_sx == 0 { exit(99); }
        return pl_sx;
    }
    if pl_ax == 0 { exit(99); }
    return pl_ax;
}

@keyed(pl_hk) fn pl_ix_put(w: u64, s: u64) -> u64 {
    let t = pl_tab(w);
    let i = pl_home(pl_skey(w, s)) & pl_hm;
    let it = 0;
    while it <= pl_hm && load64(t + 8 * i) != 0 fuel PL_HN {
        i = (i + 1) & pl_hm;
        it = it + 1;
    }
    if it > pl_hm || s >= pl_n {
        exit(99);                       // never: the table holds at most pl_n of its 2 * pl_n cells
    }
    store64(t + 8 * i, s + 1);
    return 0;
}

// Empties cell i0 of table w, shifting back the cells after it that probed
// past it.
@keyed(pl_hk) fn pl_ix_hole(w: u64, i0: u64) -> u64 {
    let t = pl_tab(w);
    if i0 >= PL_HN {
        exit(99);                       // never: cells are below PL_HN
    }
    let i = i0;
    let j = i;
    let it = 0;
    while it <= pl_hm fuel PL_HN {
        it = it + 1;
        j = (j + 1) & pl_hm;
        let v = load64(t + 8 * j);
        if v == 0 {
            break;
        }
        let k = pl_home(pl_skey(w, v - 1));
        if (i <= j && (k <= i || k > j)) || (i > j && k <= i && k > j) {
            store64(t + 8 * i, v);
            i = j;
        }
    }
    store64(t + 8 * i, 0);
    return 0;
}

// The cell of table w holding slot s, PL_NONE when none does.
@keyed(pl_hk) fn pl_ix_cell(w: u64, s: u64) -> u64 {
    let t = pl_tab(w);
    let i = pl_home(pl_skey(w, s)) & pl_hm;
    let it = 0;
    while it <= pl_hm fuel PL_HN {
        let c = load64(t + 8 * i);
        if c == 0 {
            break;
        }
        if c == wadd(s, 1) {
            return i;
        }
        i = (i + 1) & pl_hm;
        it = it + 1;
    }
    return PL_NONE;
}

@keyed(pl_hk) fn pl_ix_del(w: u64, s: u64) -> u64 {
    let c = pl_ix_cell(w, s);
    if c != PL_NONE {
        pl_ix_hole(w, c);
    }
    return 0;
}

@keyed(pl_hk) fn pl_find_hash(h32: u64) -> u64 {
    if pl_ready == 0 {
        return PL_NONE;
    }
    let k = load64(h32);
    let t = pl_tab(0);
    let i = pl_home(k) & pl_hm;
    let it = 0;
    while it <= pl_hm fuel PL_HN {
        it = it + 1;
        let c = load64(t + 8 * i);
        if c == 0 {
            break;
        }
        let s = c - 1;
        if s >= PL_N {
            exit(99);                   // never: cells hold slot + 1
        }
        if pl_h64[s] == k && mem_eq(pl_hashp(s), h32, 32) == 1 {
            return s;
        }
        i = (i + 1) & pl_hm;
    }
    return PL_NONE;
}

// The entry at sender a20, nonce kind, nonce key and nonce n (expiring
// nonces never collide: each is its own), PL_NONE when none.
@keyed(pl_hk) @span(a20, 20, key32, 32) fn pl_at(a20: u64, kind: NonceKind, key32: u64, n: u64) -> u64 {
    if kind == NonceKind.Expiring || pl_ready == 0 {
        return PL_NONE;
    }
    let k = pl_lkey(a20, kind, key32, n);
    let t = pl_tab(1);
    let i = pl_home(k) & pl_hm;
    let it = 0;
    while it <= pl_hm fuel PL_HN {
        it = it + 1;
        let c = load64(t + 8 * i);
        if c == 0 {
            break;
        }
        let s = c - 1;
        if s >= PL_N {
            exit(99);                   // never: cells hold slot + 1
        }
        if pl_k64[s] == k && pl_kind[s] == kind && pl_nonce[s] == n && mem_eq(pl_fromp(s), a20, 20) == 1 && mem_eq(pl_nkp(s), key32, 32) == 1 {
            return s;
        }
        i = (i + 1) & pl_hm;
    }
    return PL_NONE;
}

// The entry at the decoded transaction's sender, nonce key and nonce.
fn pl_find_slot(a20: u64) -> u64 {
    return pl_at(a20, plf_kind, plf_nkp(), plf_nonce);
}

// Whether a pooled entry of the sender and key holds nonce n.
fn pl_has_nonce(a20: u64, kind: NonceKind, key32: u64, n: u64) -> u64 {
    return pl_at(a20, kind, key32, n) != PL_NONE;
}
unitless pl_has_nonce "a 0/1 answer (the pool holds this nonce), not a nonce";

// The first entry of sender a20, PL_NONE when it has none.
@keyed(pl_hk) fn pl_afirst(a20: u64) -> u64 {
    let k = pl_akey(a20);
    let t = pl_tab(2);
    let i = pl_home(k) & pl_hm;
    let it = 0;
    while it <= pl_hm fuel PL_HN {
        it = it + 1;
        let c = load64(t + 8 * i);
        if c == 0 {
            break;
        }
        let s = c - 1;
        if s >= PL_N {
            exit(99);                   // never: cells hold slot + 1
        }
        if pl_a64[s] == k && mem_eq(pl_fromp(s), a20, 20) == 1 {
            return s;
        }
        i = (i + 1) & pl_hm;
    }
    return PL_NONE;
}

// reth's is_replacement_underpriced with a 10% bump.
@total fn pl_bump(old: u64) -> u64 {
    let inc = old / 10;
    if old % 10 != 0 {
        inc = inc + 1;
    }
    return wadd(old, inc);
}

@total fn pl_underpriced(i: u64) -> u64 {
    if i >= PL_N {
        return 1; // never: slots are below PL_N
    }
    if plf_mf < pl_bump(pl_mf[i]) {
        return 1;
    }
    if pl_mp[i] != 0 && plf_mp != 0 && plf_mp < pl_bump(pl_mp[i]) {
        return 1;
    }
    return 0;
}

// A free slot, PL_NONE when the pool is full.
@ensures(pl_nfr <= old(pl_nfr)) @total fn pl_free_slot() -> u64 {
    // pl_nfr > PL_N never happens (it trapped before)
    if pl_nfr == 0 || pl_nfr > PL_N {
        return PL_NONE;
    }
    pl_nfr = pl_nfr - 1;
    let s = pl_fr[pl_nfr];
    if s >= pl_hw && s < PL_N {
        pl_hw = s + 1;
    }
    return s;
}

// Entry i's raw bytes: in its PL_SMALL slot, or its slot of pl_bigm when
// longer.
fn pl_rawp(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if pl_len[i] > PL_SMALL {
        return wadd(pl_bigm, wmul(i, PL_MAXIN));
    }
    return wadd(pl_raw, wmul(i, PL_SMALL));
}
// The same n = pl_len[i] bytes as a span, for the block builder's copy.
@trusted("entry i's raw bytes: its PL_MAXIN-byte slot of pl_bigm (PL_N * PL_MAXIN bytes; pl_put refuses a longer one) when longer than PL_SMALL, else its PL_SMALL-byte slot of pl_raw (PL_N * PL_SMALL bytes); both mapped together with pl_raw (pl_maps); n == pl_len[i] and i < PL_N are checked here") @span(return, n) fn pl_rawn(i: u64, n: u64) -> u64 {
    if i >= PL_N || n != pl_len[i] || pl_raw == 0 {
        exit(99);
    }
    return pl_rawp(i);
}

@unspecced("pl_nonce[i] takes the decoded plf_nonce: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @ensures(pl_count == old(pl_count) + 1 && pl_seqn == old(pl_seqn) + 1 && pl_nput == old(pl_nput) + 1) fn pl_put(i: u64, n: u64, h32: u64) -> u64 {
    if i >= PL_N || pl_count >= PL_N || n > PL_MAXIN || pl_bigm == 0 {
        exit(99);                  // never: slots are below PL_N, pl_count counts the used ones, pl_validate refused more than PL_MAXIN bytes, pl_init mapped pl_bigm
    }
    if pl_seqn == 18446744073709551615 || pl_nput == 18446744073709551615 {
        exit(99);                  // never: one put a nanosecond would take 584 years
    }
    pl_count = pl_count + 1;
    pl_used[i] = 1;
    pl_len[i] = n;
    mem_copy(pl_rawp(i), pl_buf, n);
    mem_copy(pl_hashp(i), h32, 32);
    mem_copy(pl_fromp(i), bufaddr(pl_from20), 20);
    mem_copy(pl_nkp(i), plf_nk, 32);
    pl_kind[i] = plf_kind;
    pl_nonce[i] = plf_nonce;
    pl_mf[i] = plf_mf;
    pl_mp[i] = plf_mp;
    pl_gas[i] = plf_gas;
    pl_ty[i] = pool_o(pl_t);
    pl_vb[i] = plf_vb;
    pl_seqn = pl_seqn + 1;
    pl_seq[i] = pl_seqn;
    pl_sub[i] = 0;
    pl_loc[i] = 1 - pl_gadm;
    pl_tsn[i] = 0;
    pl_cn[pl_loc[i]] = wadd(pl_cn[pl_loc[i]], 1);
    pl_cb[pl_loc[i]] = wadd(pl_cb[pl_loc[i]], n);
    pl_nput = pl_nput + 1;
    pl_new[i] = 0;
    pl_gsp[i] = 0;
    pl_cc[i] = 0;
    pl_gen[i] = 0;
    pl_h64[i] = load64(h32);
    pl_ix_put(0, i);
    pl_l64[i] = 0;
    if plf_kind == NonceKind.Expiring {
        pl_nexp = wadd(pl_nexp, 1);
    } else {
        pl_k64[i] = pl_lkey(bufaddr(pl_from20), plf_kind, plf_nkp(), plf_nonce);
        pl_l64[i] = pl_lfpk(bufaddr(pl_from20), plf_kind, plf_nkp());
        pl_ix_put(1, i);
    }
    // linked second in the sender's list (its first stays the table's)
    pl_a64[i] = pl_akey(bufaddr(pl_from20));
    let f = pl_afirst(bufaddr(pl_from20));
    pl_apv[i] = 0;
    pl_anx[i] = 0;
    if f >= PL_N {
        if f != PL_NONE {
            exit(99);                   // never: pl_afirst answers a slot
        }
        pl_ix_put(2, i);
        pl_aq[i] = 0;
    } else {
        let fx = pl_anx[f];
        if fx > PL_N {
            exit(99);                   // never: links are slots + 1
        }
        pl_anx[i] = fx;
        pl_apv[i] = f + 1;
        if fx != 0 {
            pl_apv[fx - 1] = i + 1;
        }
        pl_anx[f] = i + 1;
    }
    return 0;
}

// Drops entry i from the pool. @effect(lanegap): a drop that may leave
// the entry's nonce lane a gap must remember it (pl_lost_remove), so the
// lane's later transactions are shed rather than fill the queued subpool
// (#549); the grants are the drops that open none: mined or below the
// state nonce (rpool_on_block, pl_sender_pass), an expiring nonce (no
// lane), replaced at its nonce (pl_admit), every entry at once (val_rpc
// pl_sink_more).
@ensures(pl_count <= old(pl_count) && pl_nfr >= old(pl_nfr)) @effect(lanegap) fn pl_remove(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if pl_used[i] == 0 {
        return 0;
    }
    pl_ix_del(0, i);
    if pl_kind[i] == NonceKind.Expiring {
        pl_nexp = wsub(pl_nexp, 1);
    } else {
        pl_ix_del(1, i);
    }
    let p = pl_apv[i];
    let nx = pl_anx[i];
    if p > PL_N || nx > PL_N {
        exit(99);                  // never: links are slots + 1
    }
    if pl_sub[i] == PL_QUEUED {
        pl_aqadd(i, p, 0);
    }
    if p == 0 && nx != 0 {
        pl_aq[nx - 1] = pl_aq[i];
    }
    if p != 0 {
        pl_anx[p - 1] = nx;
        if nx != 0 {
            pl_apv[nx - 1] = p;
        }
    } else {
        let c = pl_ix_cell(2, i);
        if nx == 0 {
            if c != PL_NONE {
                pl_ix_hole(2, c);
            }
        } else {
            // the next entry, of the same sender (the same key), is first now
            pl_apv[nx - 1] = 0;
            if c != PL_NONE {
                pl_cell_set(2, c, nx);
            }
        }
    }
    let cx = 2 * pl_sub[i] + pl_loc[i];
    pl_cn[cx] = wsub(pl_cn[cx], 1);
    pl_cb[cx] = wsub(pl_cb[cx], pl_len[i]);
    pl_used[i] = 0;
    pl_new[i] = 0;
    if pl_count == 0 {
        exit(99);                       // never: slot i was used, so pl_count counts it
    }
    pl_count = pl_count - 1;
    if pl_nfr >= PL_N {
        exit(99);                       // never: a removed slot was taken from the free list
    }
    pl_fr[pl_nfr] = i;
    pl_nfr = pl_nfr + 1;
    return 0;
}

// Entry i's subpool from its chain flag and fee cap: pending with a
// complete nonce chain and a fee cap at the base fee, else queued; one that
// turns pending is listed for pl_announce_new.
fn pl_resub(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    let sub = PL_QUEUED;
    if pl_cc[i] == 1 && pl_mf[i] >= pl_bf {
        sub = PL_PENDING;
    }
    if sub == PL_PENDING && pl_sub[i] != PL_PENDING && pl_new[i] == 0 {
        pl_new[i] = 1;
        if pl_nln >= PL_N {
            exit(99);                   // never: each slot is listed once until announced
        }
        pl_nl[pl_nln] = i;
        pl_nln = pl_nln + 1;
    }
    if sub != PL_PENDING {
        pl_new[i] = 0;
    }
    if pl_sub[i] != sub {
        if pl_sub[i] == PL_QUEUED {
            pl_aqadd(i, 1, 0);
        }
        if sub == PL_QUEUED {
            pl_aqadd(i, 1, 1);
        }
        let c = 2 * pl_sub[i] + pl_loc[i];
        pl_cn[c] = wsub(pl_cn[c], 1);
        pl_cb[c] = wsub(pl_cb[c], pl_len[i]);
        c = 2 * sub + pl_loc[i];
        pl_cn[c] = wadd(pl_cn[c], 1);
        pl_cb[c] = wadd(pl_cb[c], pl_len[i]);
    }
    pl_sub[i] = sub;
    return 0;
}

// Entry i's chain is complete: so is each pooled one after it in its nonce
// lane, up to the first gap.
fn pl_walk(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    let a = pl_fromp(i);
    let k = pl_nkp(i);
    let kind = NonceKind(pl_kind[i]);
    let n = wadd(pl_nonce[i], 1);
    let jt = 0;
    while jt < PL_N fuel PL_N {
        jt = jt + 1;
        let j = pl_at(a, kind, k, n);
        if j >= PL_N {
            break;                      // PL_NONE (pl_at answers a slot)
        }
        if pl_cc[j] == 1 {
            break;
        }
        pl_cc[j] = 1;
        pl_resub(j);
        n = wadd(n, 1);
    }
    return 0;
}

// The head's base fee into pl_bf (0 without a head).
fn pl_head_bf() -> u64 {
    pl_bf = 0;
    if pl_head_env() == 0 {
        pl_bf = pl_envw(BE_BASE_FEE);
    }
    return 0;
}

// The entry just admitted at slot i, its sender's state nonce sn: its
// chain is complete at sn or after a complete entry at its nonce - 1, and
// then it completes the ones after it.
fn pl_place(i: u64, sn: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    pl_head_bf();
    pl_tsn[i] = sn;
    let cc = 0;
    if pl_kind[i] == NonceKind.Expiring || pl_nonce[i] <= sn {
        cc = 1;
    } else {
        let p = pl_at(pl_fromp(i), NonceKind(pl_kind[i]), pl_nkp(i), wsub(pl_nonce[i], 1));
        if p < PL_N && pl_cc[p] == 1 {
            cc = 1;
        }
    }
    pl_cc[i] = cc;
    pl_resub(i);
    if cc == 1 {
        pl_walk(i);
    }
    return 0;
}

// Sender a20's entries against the head state, once per block pass: those
// whose nonce the state used are dropped, and the chains are found again
// from each lane's state nonce.
@grant(lanegap) fn pl_sender_pass(a20: u64) -> u64 {
    let f = pl_afirst(a20);
    if f >= PL_N || pl_gen[f] == pl_blk {
        return 0;                       // PL_NONE (a slot is below PL_N)
    }
    let pn = PL_NONE;               // the account nonce, read once
    let j = f;
    let jt = 0;
    while j != PL_NONE && jt < PL_N fuel PL_N {
        jt = jt + 1;
        if j >= PL_N {
            exit(99);                   // never: links are slots + 1
        }
        let nx = PL_NONE;
        let jx = pl_anx[j];
        if jx > PL_N {
            exit(99);                   // never: links are slots + 1
        }
        if jx != 0 {
            nx = jx - 1;
        }
        pl_gen[j] = pl_blk;
        if pl_kind[j] != NonceKind.Expiring {
            let sn = 0;
            if pl_kind[j] == NonceKind.Proto {
                if pn == PL_NONE {
                    pn = pl_state_nonce(a20, NonceKind.Proto, pl_nkp(j));
                }
                sn = pn;
            } else {
                sn = pl_state_nonce(a20, NonceKind(pl_kind[j]), pl_nkp(j));
            }
            if pl_nonce[j] < sn {
                pl_remove(j);
            } else {
                pl_tsn[j] = sn;
                pl_cc[j] = 0;
            }
        }
        j = nx;
    }
    // each lane's entry at its state nonce completes the chain after it;
    // the rest wait queued
    j = pl_afirst(a20);
    let jt = 0;
    while j != PL_NONE && jt < PL_N fuel PL_N {
        jt = jt + 1;
        if j >= PL_N {
            exit(99);                   // never: links are slots + 1
        }
        if pl_kind[j] != NonceKind.Expiring && pl_nonce[j] == pl_tsn[j] && pl_cc[j] == 0 {
            pl_cc[j] = 1;
            pl_resub(j);
            pl_walk(j);
        }
        let jx = pl_anx[j];
        if jx == 0 || jx > PL_N {
            j = PL_NONE;
        } else {
            j = jx - 1;
        }
    }
    j = pl_afirst(a20);
    let jt = 0;
    while j != PL_NONE && jt < PL_N fuel PL_N {
        jt = jt + 1;
        if j >= PL_N {
            exit(99);                   // never: links are slots + 1
        }
        if pl_kind[j] != NonceKind.Expiring && pl_cc[j] == 0 {
            pl_resub(j);
        }
        let jx = pl_anx[j];
        if jx == 0 || jx > PL_N {
            j = PL_NONE;
        } else {
            j = jx - 1;
        }
    }
    return 0;
}

// Announces the entries that turned pending: by nonce, then arrival (a
// filled gap's transaction first, then the ones it promoted); a long list
// (a base fee change) in the order it was found.
fn pl_announce_new() -> u64 {
    let n = pl_nln;
    if n <= 512 {
        let a = 1;
        while a < n fuel 512 {
            let x = pl_nl[a];
            let b = a;
            while b > 0 fuel 512 {
                let y = pl_nl[b - 1];
                if pl_nonce[y] < pl_nonce[x] || (pl_nonce[y] == pl_nonce[x] && pl_seq[y] < pl_seq[x]) {
                    break;
                }
                pl_nl[b] = y;
                b = b - 1;
            }
            pl_nl[b] = x;
            a = a + 1;
        }
    }
    let k = 0;
    while k < n fuel PL_N {
        let i = pl_nl[k];
        if pl_used[i] == 1 && pl_new[i] == 1 && pl_sub[i] == PL_PENDING {
            pl_new[i] = 0;
            pl_announce(i);
        }
        k = k + 1;
    }
    pl_nln = 0;
    return 0;
}

// ---- room ------------------------------------------------------------------------
//
// A subpool at its count or byte cap (pl_init) makes room by evicting its
// worst entries in key order (pl_mkkey, lowest first): gossiped ones before
// ones sent to this node, past the sender's first PL_SLOTS of a nonce lane
// before within them, a lower fee cap before a higher one, then in the
// pending subpool the deepest of a nonce chain first (chain tails go first,
// so no gap opens; pl_cut demotes what an eviction would leave after a gap)
// and in the queued one too: the oldest queued entry is the one nearest its
// gap (the next to turn pending once a pipelined batch handed over out of
// order lands), and evicting it left its sender a gap for good, every later
// transaction of the sender queued behind it until evicted in turn (at
// 45,000 tx/s offered: the pending subpool empty, the queued one full, 95%
// of what the RPC took evicted). A newcomer evicts only entries
// worse than itself, and a gossiped one only gossiped ones, which also hold
// at most PL_GPCT percent of each subpool: so a transaction that fills a
// nonce gap or extends a pending chain is admitted while anything worse is
// pooled, and "txpool is full" means the subpool holds only entries at
// least as good. Each eviction makes 1/256 of the cap more room than it
// needs, so the scan it costs (the store, its slots below pl_hw) is shared by the
// admissions after it.

@total fn pl_mkkey(loc: u64, dep: u64, mf: u64, sub: u64, seq: u64) -> u64 {
    let k = (loc & 1) << 63;
    if dep < pl_slots {
        k = k | 4611686018427387904;
    }
    let f = mf >> 20;
    if f > 1073741823 {
        f = 1073741823;
    }
    k = k | (f << 32);
    // both subpools: the deepest in its nonce lane lowest (sub and seq no
    // longer order it: a queued entry's age is not its worth)
    let d = dep;
    if d > 4294967295 {
        d = 4294967295;
    }
    k = k | (4294967295 - d);
    return k;
}

// Entry i's place in its nonce lane past the state nonce (0 for an
// expiring nonce).
fn pl_depth(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    let n = pl_nonce[i];
    let t = pl_tsn[i];
    if pl_kind[i] == NonceKind.Expiring || n <= t {
        return 0;
    }
    return n - t;
}

// ---- dropped lanes -----------------------------------------------------------------
//
// A transaction this pool refused for room, or evicted, leaves its nonce
// lane a gap that only the same nonce sent again fills: a client that
// signs ahead and does not resend (scripts/mixnet/blast.sh) has every later
// transaction of the lane stuck behind it. The pool remembers the lowest
// such nonce per lane (direct-mapped by pl_lfpk, PL_LN of them; one lost to
// a collision only costs the shedding) while the lane's state nonce has not
// passed it, and then sheds the lane whole: its later transactions are
// refused before they cost an execution (pl_shed_new), its queued entries
// behind the gap are the first evicted, and its pending backlog the next
// (tail first, so no new gap opens), ahead of any other sender's entry. A
// full pool so drops whole senders, one at a time, until what the rest
// offer fits: before, each refusal or eviction left another sender a gap
// whose later transactions filled the queued subpool (at 45,000 tx/s
// offered by 48 pipelined senders every validator's pending subpool ran
// empty and its queued one full, tx/block down to ~3,400), and a deepest-
// first eviction across senders cut every sender's tail at once.

@total @span(a20, 20, key32, 32) fn pl_lfpk(a20: u64, kind: NonceKind, key32: u64) -> u64 {
    let k = pl_lkey(a20, kind, key32, 0);
    if k == 0 {
        k = 1;
    }
    return k;
}

@total fn pl_lslot(fp: u64) -> u64 {
    return (fp ^ (fp >> 23) ^ (fp >> 47)) & (PL_LN - 1);
}

// The lowest dropped nonce of lane fp, PL_NONE when none is remembered.
@total fn pl_lost_get(fp: u64) -> u64 {
    let s = pl_lslot(fp);
    if fp != 0 && pl_lfp[s] == fp {
        return pl_lnc[s];
    }
    return PL_NONE;
}

// Lane fp lost nonce n here; its entries turn evictable before any other's,
// so pl_trim's remembered failures are forgotten.
@total fn pl_lost_note(fp: u64, n: u64) -> u64 {
    if fp == 0 {
        return 0;
    }
    let s = pl_lslot(fp);
    if pl_lfp[s] == fp && pl_lnc[s] <= n {
        return 0;
    }
    pl_lfp[s] = fp;
    pl_lnc[s] = n;
    pl_tf_blk[0] = 0;
    pl_tf_blk[1] = 0;
    pl_tf_blk[2] = 0;
    pl_tf_blk[3] = 0;
    return 0;
}

// The decoded newcomer's lane lost nonce m: m itself fills the gap.
@total fn pl_lost_fill(fp: u64, n: u64) -> u64 {
    let s = pl_lslot(fp);
    if fp != 0 && pl_lfp[s] == fp && pl_lnc[s] == n {
        pl_lfp[s] = 0;
    }
    return 0;
}

// The decoded newcomer from pl_from20 (no entry at its nonce yet): 1 when
// its lane lost a nonce below it here that its state nonce has not passed.
fn pl_shed_new() -> u64 {
    if plf_kind == NonceKind.Expiring {
        return 0;
    }
    let m = pl_lost_get(pl_lfpk(bufaddr(pl_from20), plf_kind, plf_nkp()));
    if m == PL_NONE || plf_nonce <= m {
        return 0;
    }
    if m < pl_state_nonce(bufaddr(pl_from20), plf_kind, plf_nkp()) {
        return 0;
    }
    return 1;
}

fn pl_key(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if pl_l64[i] != 0 {
        let m = pl_lost_get(pl_l64[i]);
        if m != PL_NONE && m >= pl_tsn[i] && pl_nonce[i] != m {
            let d = pl_depth(i);
            if d > 4294967295 {
                d = 4294967295;
            }
            if pl_nonce[i] > m {
                return 4294967295 - d;                // behind the dropped nonce: worthless
            }
            return 4294967296 | (4294967295 - d);     // the dropped lane's backlog, tail first
        }
    }
    return pl_mkkey(pl_loc[i], pl_depth(i), pl_mf[i], pl_sub[i], pl_seq[i]);
}

@halts("unreviewed") fn pl_kswap(a: u64, b: u64) -> u64 {
    if a >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if b >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    let k = pl_kk[a];
    pl_kk[a] = pl_kk[b];
    pl_kk[b] = k;
    let s = pl_ks[a];
    pl_ks[a] = pl_ks[b];
    pl_ks[b] = s;
    return 0;
}

// pl_kk / pl_ks[lo0..hi0) reordered so that its k - lo0 lowest keys come
// first, at lo0..k (a quickselect with three-way partitions; its rounds
// are counted under the fuel, so a key order that needs more stops it with
// a partial selection rather than running the loop out of steps).
@halts("unreviewed") fn pl_qsel(lo0: u64, hi0: u64, k: u64) -> u64 {
    let lo = lo0;
    let hi = hi0;
    if hi > PL_N {
        hi = PL_N;                   // never: candidates are slots
    }
    let rounds = 0;
    while lo < hi && hi - lo > 1 && k > lo && k < hi && rounds < 4096 fuel 4096 {
        rounds = rounds + 1;
        if hi > PL_N || lo >= hi {
            exit(99);                // never: lo < hi <= PL_N
        }
        let mid = lo + (hi - lo) / 2;
        if mid >= PL_N {
            exit(99);                // never: mid < hi
        }
        let a = pl_kk[lo];
        let b = pl_kk[mid];
        let c = pl_kk[hi - 1];
        let pv = c;
        if (a <= b && b <= c) || (c <= b && b <= a) {
            pv = b;
        } else if (b <= a && a <= c) || (c <= a && a <= b) {
            pv = a;
        }
        let lt = lo;
        let i = lo;
        let gt = hi;
        let st = 0;                  // each step moves i up or gt down
        while i < gt && gt <= PL_N && st < PL_N fuel PL_N {
            st = st + 1;
            let x = pl_kk[i];
            if x < pv {
                pl_kswap(lt, i);
                lt = wadd(lt, 1);
                i = i + 1;
            } else if x > pv {
                gt = gt - 1;
                pl_kswap(i, gt);
            } else {
                i = i + 1;
            }
        }
        if k <= lt {
            hi = lt;
        } else if k >= gt {
            lo = gt;
        } else {
            return 0;
        }
    }
    return 0;
}

// Pending entry i leaves: the entries after it in its nonce lane, whose
// chain it completed, turn queued and leave the block builder.
fn pl_cut(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if pl_kind[i] == NonceKind.Expiring {
        return 0;
    }
    let a = pl_fromp(i);
    let k = pl_nkp(i);
    let kind = NonceKind(pl_kind[i]);
    let n = wadd(pl_nonce[i], 1);
    let jt = 0;
    while jt < PL_N fuel PL_N {
        jt = jt + 1;
        let j = pl_at(a, kind, k, n);
        if j >= PL_N {
            break;                      // PL_NONE (pl_at answers a slot)
        }
        if pl_cc[j] == 0 {
            break;
        }
        pl_cc[j] = 0;
        pl_resub(j);
        pl_sink_del(pl_hashp(j));
        pl_n_cut = wadd(pl_n_cut, 1);
        n = wadd(n, 1);
    }
    return 0;
}

// Entry i dropped for room: its lane remembers the nonce it lost
// (pl_lost_note) and the block builder's copy goes too.
@grant(lanegap) fn pl_lost_remove(i: u64) -> u64 { pl_lost_note(pl_l64[i], pl_nonce[i]); pl_sink_del(pl_hashp(i)); return pl_remove(i); }

// Evicts entry i, which pl_trim chose from subpool sub (a pending one an
// eviction before it in the same trim demoted is counted as pending).
// Through pl_lost_remove: a plain pl_remove here is error 90
// (bugrev/evict_gap_549).
fn pl_evict(i: u64, sub: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if pl_used[i] == 0 {
        return 0;
    }
    if pl_sub[i] == PL_PENDING {
        pl_cut(i);
    } else if sub == PL_PENDING && pl_n_cut > 0 {
        pl_n_cut = wsub(pl_n_cut, 1);
    }
    if sub == PL_PENDING {
        pl_n_evp = wadd(pl_n_evp, 1);
    } else {
        pl_n_evq = wadd(pl_n_evq, 1);
    }
    return pl_lost_remove(i);
}

// Evicts entries of subpool sub (gossiped ones only, when gonly) whose key
// is below lim, slot prot spared, lowest first, until need_n entries and
// need_b bytes are free, and the slack beyond: 1; 0 when those candidates
// cannot free that much (none evicted). A failure is remembered until the
// next block or 256 more entries, so a full subpool refuses the newcomers
// no better than the one that failed without a scan each.
fn pl_trim(sub: u64, need_n: u64, need_b: u64, gonly: u64, lim: u64, prot: u64) -> u64 {
    if sub < PL_PENDING || sub > PL_QUEUED {
        exit(99);                    // never: a subpool
    }
    let mi = 2 * (sub - 1) + (gonly & 1);
    let cmp = lim;
    if pl_tf_blk[mi] == wadd(pl_blk, 1) && wsub(pl_nput, pl_tf_put[mi]) < 256 && cmp <= pl_tf_key[mi] {
        return 0;
    }
    pl_n_trim = wadd(pl_n_trim, 1);
    let m = 0;
    let cb = 0;
    let i = 0;
    while i < pl_hw && i < PL_N fuel PL_N {
        if pl_used[i] == 1 && pl_sub[i] == sub && i != prot && (gonly == 0 || pl_loc[i] == 0) {
            let k = pl_key(i);
            if k < lim && m < PL_N {
                pl_kk[m] = k;
                pl_ks[m] = i;
                m = m + 1;
                cb = wadd(cb, pl_len[i]);
            }
        }
        i = i + 1;
    }
    if m == 0 || m < need_n || cb < need_b {
        pl_tf_blk[mi] = wadd(pl_blk, 1);
        pl_tf_put[mi] = pl_nput;
        pl_tf_key[mi] = cmp;
        return 0;
    }
    let cap = pl_cap_p;
    if sub == PL_QUEUED {
        cap = pl_cap_q;
    }
    let slack = cap / 256;
    if sub == PL_QUEUED {
        slack = cap / 32;            // queued entries are gapped: make room for many at once
    }
    let e = wadd(need_n, slack);
    if need_b > 0 {
        let avg = cb / m;
        if avg > 1099511627776 {
            avg = 1099511627776;     // never: bytes pooled
        }
        let eb = wadd(wadd(need_b / (avg + 1), 1), slack);
        if eb > e {
            e = eb;
        }
    }
    if e > m {
        e = m;
    }
    let fb = 0;
    let j = 0;
    let rt = 0;                      // each round evicts at least one
    while j < m && (j < e || fb < need_b) && rt < PL_N fuel PL_N {
        rt = rt + 1;
        // the next lowest keys: e at first, then slack more while bytes lack
        let hi = e;
        if j >= e {
            hi = wadd(wadd(j, slack), 1);
            if hi > m {
                hi = m;
            }
        }
        pl_qsel(j, m, hi);
        while j < hi && j < PL_N fuel PL_N {
            let x = pl_ks[j];
            if x >= PL_N {
                exit(99);               // never: candidates are slots
            }
            fb = wadd(fb, pl_len[x]);
            pl_evict(x, sub);
            j = j + 1;
        }
    }
    return 1;
}

// The sender's queued entries (every lane), up to lim: the count its first
// entry keeps (pl_aq, which pl_resub and pl_remove move), not a walk of its
// list, which a sender with thousands pooled made the admission's cost.
fn pl_nqueued(a20: u64, lim: u64) -> u64 {
    let j = pl_afirst(a20);
    if j >= PL_N {
        return 0;                    // PL_NONE (a slot is below PL_N)
    }
    if pl_aq[j] < lim {
        return pl_aq[j];
    }
    return lim;
}

// Entry i's sender's queued count (on its first entry: i itself when p, its
// pl_apv, is 0) one up (up 1) or down.
fn pl_aqadd(i: u64, p: u64, up: u64) -> u64 {
    let f = i;
    if p != 0 {
        f = pl_afirst(pl_fromp(i));
    }
    if f >= PL_N {
        return 0;                    // PL_NONE (a slot is below PL_N)
    }
    if up == 1 {
        pl_aq[f] = wadd(pl_aq[f], 1);
    } else if pl_aq[f] != 0 {
        pl_aq[f] = wsub(pl_aq[f], 1);
    }
    return 0;
}

// Room in subpool sub for a newcomer of n bytes at depth dep (the decoded
// transaction, plf_*): 0, after evicting worse entries if it had to; 1
// when the subpool is full of entries at least as good.
fn pl_room(sub: u64, n: u64, dep: u64) -> u64 {
    let cap = pl_cap_p;
    let capb = pl_capb_p;
    if sub == PL_QUEUED {
        cap = pl_cap_q;
        capb = pl_capb_q;
    }
    if sub > PL_QUEUED {
        exit(99);                    // never: a subpool
    }
    let g = 2 * sub;                 // gossiped; g + 1 sent here
    let cnt = wadd(pl_scn(sub), 1);
    let byt = wadd(pl_scb(sub), n);
    let nn = 0;
    let nb = 0;
    if cnt > cap {
        nn = cnt - cap;
    }
    if byt > capb {
        nb = byt - capb;
    }
    if pl_gadm == 1 {
        let gc = wmul(cap, pl_gpct) / 100;
        let gb = wmul(capb / 100, pl_gpct);
        let gn = wadd(pl_cn[g], 1);
        let gnb = wadd(pl_cb[g], n);
        if gn > gc && gn - gc > nn {
            nn = gn - gc;
        }
        if gnb > gb && gnb - gb > nb {
            nb = gnb - gb;
        }
    }
    if nn == 0 && nb == 0 {
        return 0;
    }
    let lim = pl_mkkey(1 - (pl_gadm & 1), dep, plf_mf, sub, wadd(pl_seqn, 1));
    if sub == PL_PENDING {
        // a pending entry goes only for a newcomer of a better class
        // (sent here over gossiped, within its sender's PL_SLOTS over past
        // them, a higher fee cap), never for a deeper one of its own class:
        // a tail evicted for one that is not better would leave its sender
        // a gap that its next transactions wait behind
        lim = lim & 18446744069414584320;
    }
    if pl_trim(sub, nn, nb, pl_gadm, lim, PL_NONE) == 1 {
        return 0;
    }
    return 1;
}

// The decoded newcomer from pl_from20 is refused: its lane lost its nonce.
fn pl_lost_newcomer() -> u64 {
    if plf_kind != NonceKind.Expiring {
        pl_lost_note(pl_lfpk(bufaddr(pl_from20), plf_kind, plf_nkp()), plf_nonce);
    }
    return 0;
}

// The decoded transaction from pl_from20 (no pooled one at its nonce), its
// state nonce pl_vsn: 0 when it may be pooled, room made; 1 refused, the
// subpool it would enter full, or the sender's queued entries at PL_AQMAX.
fn pl_admit_room(n: u64) -> u64 {
    pl_head_bf();
    let a = bufaddr(pl_from20);
    let cc = 0;
    if plf_kind == NonceKind.Expiring || plf_nonce <= pl_vsn {
        cc = 1;
    } else {
        let p = pl_at(a, plf_kind, plf_nkp(), wsub(plf_nonce, 1));
        if p < PL_N && pl_cc[p] == 1 {
            cc = 1;
        }
    }
    let sub = PL_QUEUED;
    if cc == 1 && plf_mf >= pl_bf {
        sub = PL_PENDING;
    }
    let dep = 0;
    if plf_kind != NonceKind.Expiring && plf_nonce > pl_vsn {
        dep = plf_nonce - pl_vsn;
    }
    if sub == PL_QUEUED && pl_nqueued(a, pl_aqmax) >= pl_aqmax {
        pl_n_acct = wadd(pl_n_acct, 1);
        pl_lost_newcomer();
        return 1;
    }
    if pl_room(sub, n, dep) != 0 {
        pl_n_full = wadd(pl_n_full, 1);
        pl_lost_newcomer();
        return 1;
    }
    return 0;
}

// After entry i was placed: the pending subpool its promotions took past
// its cap gives back the tail of i's own nonce chain (deepest first, i
// itself kept), and a queued subpool past its cap evicts its worst entries
// (a gossiped newcomer's only gossiped ones).
fn pl_fit(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if pl_sub[i] == PL_PENDING && pl_kind[i] != NonceKind.Expiring && pl_pover() == 1 {
        // a dropped lane's backlog goes first, then i's own tail
        let pc = pl_scn(PL_PENDING);
        let pb = pl_scb(PL_PENDING);
        let xn = 0;
        let xb = 0;
        if pc > pl_cap_p {
            xn = pc - pl_cap_p;
        }
        if pb > pl_capb_p {
            xb = pb - pl_capb_p;
        }
        pl_trim(PL_PENDING, xn, xb, pl_gadm, PL_SHEDK, i);
        let a = pl_fromp(i);
        let k = pl_nkp(i);
        let kind = NonceKind(pl_kind[i]);
        let n = pl_nonce[i];
        let ft = 0;
        while ft < PL_N && pl_at(a, kind, k, wadd(n, 1)) != PL_NONE fuel PL_N {
            ft = ft + 1;
            n = wadd(n, 1);
        }
        ft = 0;
        while ft < PL_N && n > pl_nonce[i] && pl_pover() == 1 fuel PL_N {
            ft = ft + 1;
            let j = pl_at(a, kind, k, n);
            if j != PL_NONE {
                if j >= PL_N {
                    exit(99);           // never: pl_at answers a slot
                }
                pl_evict(j, pl_sub[j]);
            }
            n = n - 1;
        }
    }
    let sub = PL_QUEUED;
    while sub <= PL_QUEUED fuel 1 {
        let cap = pl_cap_p;
        let capb = pl_capb_p;
        if sub == PL_QUEUED {
            cap = pl_cap_q;
            capb = pl_capb_q;
        }
        let cnt = pl_scn(sub);
        let byt = pl_scb(sub);
        if cnt > cap || byt > capb {
            let nn = 0;
            let nb = 0;
            if cnt > cap {
                nn = cnt - cap;
            }
            if byt > capb {
                nb = byt - capb;
            }
            pl_trim(sub, nn, nb, pl_gadm, 18446744073709551615, i);
        }
        sub = sub + 1;
    }
    return 0;
}

// After an imported block (node/rpc.tl rpc_after_block, which filed it as
// the head): drop the entries it included, then classify its senders'
// entries against the new head, every entry's subpool when the base fee
// moved, and drop expiring nonces past their valid_before.
@grant(lanegap) fn rpool_on_block() -> u64 {
    if pl_count == 0 {
        return 0;
    }
    pl_blk = wadd(pl_blk, 1);
    pl_head_bf();
    let s = rs_slot(rs_head);
    if s != RS_NONE {
        let rec = rs_rec(s);
        let ntx = load64(rec + 8);
        let k = 0;
        while k < ntx && k < IMP_MAX_TX fuel IMP_MAX_TX {
            let j = pl_find_hash(rs_at(s, RS_HDR + k * RS_TX + 32, 32));
            if j != PL_NONE {
                pl_remove(j);
            }
            k = k + 1;
        }
        k = 0;
        while k < ntx && k < IMP_MAX_TX fuel IMP_MAX_TX {
            pl_sender_pass(rs_at(s, RS_HDR + k * RS_TX, 20));
            k = k + 1;
        }
    }
    let ts = pl_envw(BE_TIMESTAMP);
    let all = 0;
    if pl_bfset != wadd(pl_bf, 1) {
        all = 1;
        pl_bfset = wadd(pl_bf, 1);
    }
    if all == 1 || pl_nexp > 0 {
        let i = 0;
        while i < pl_hw && i < PL_N fuel PL_N {
            if pl_used[i] == 1 {
                if pl_kind[i] == NonceKind.Expiring && pl_vb[i] != 0 && pl_vb[i] <= ts {
                    pl_remove(i);
                } else if all == 1 {
                    pl_resub(i);
                }
            }
            i = i + 1;
        }
    }
    pl_announce_new();
    // every pending entry again when the builder may have dropped one (its
    // strikes, its time to live, a full ring) that the pool still holds
    // (one whose first offer missed, pl_sink_miss, is still new: gossiped
    // and announced now)
    if pl_sink_lost() == 1 {
        let j2 = 0;
        while j2 < pl_hw && j2 < PL_N fuel PL_N {
            if pl_used[j2] == 1 && pl_sub[j2] == PL_PENDING {
                pl_sink_new = 1 - pl_gsp[j2];
                pl_sink_miss = 0;
                let rn_j2 = pl_len[j2];
                pl_sink_add(pl_rawn(j2, rn_j2), rn_j2, pl_hashp(j2));
                if pl_sink_miss == 0 {
                    pl_gsp[j2] = 1;
                }
                pl_sink_new = 0;
            }
            j2 = j2 + 1;
        }
    }
    return 0;
}

// ---- eth_sendRawTransaction ------------------------------------------------------

// A batch's raw transactions, posted to the sender recovery workers before
// the batch is answered (node/rpc.tl rpc_handle): each
// "eth_sendRawTransaction" in the body and the "0x.." string after it,
// decoded and hashed, so the workers recover the senders in parallel while
// pl_admit takes them in order (pl_rec_take, by hash: a string this scan
// misreads only goes unrecovered here and is recovered at admission). Only
// where there are workers (node/val_rpc.tl; the follower has none), for
// batches of PL_PF_MIN or more.
const PL_PF_MIN = 8;
var pl_pf_name: [u8; 24] = "eth_sendRawTransaction";
var pl_pfb: u64;                   // PL_BUFCAP: one decoded transaction
var pl_pfh: [u8; 32];
var pl_n_pf: u64;                  // transactions posted


// pl_pfb, mapped at startup (pl_static_init) or on first use.
fn pl_pfb_map() -> u64 {
    if pl_pfb == 0 {
        pl_pfb = nd_mmap(PL_BUFCAP);
    }
    return 0;
}

@halts("unreviewed") @span(return, PL_BUFCAP) fn pl_pfbp() -> u64 {
    if pl_pfb == 0 { exit(99); }
    return pl_pfb;
}

// The batch body a[0..n]: its raw transactions posted to the sender
// recovery workers (pl_rec_post) before the batch is served.
@span(a, n) fn rpool_prefetch(a: u64, n: u64) -> u64 {
    if pl_rec_on() == 0 {
        return 0;
    }
    if n > RQ_CAP {
        return 0;                    // never: a request body fits RQ_CAP
    }
    pl_init();
    if pl_nfr == 0 {
        return 0;                    // full: refused before recovery
    }
    pl_pfb_map();
    let pf = pl_pfbp();
    pl_rec_batch();
    // count first: a short batch is not worth the workers' round trip
    let cnt = 0;
    let q = 0;
    let st = 0;                      // steps: each moves q on
    while q + 22 <= n && st < RQ_CAP fuel RQ_CAP {
        st = st + 1;
        if load8(a + q) == 'e' && rq_eq_at(a, n, q, 22, bufaddr(pl_pf_name)) == 1 {
            cnt = wadd(cnt, 1);
            q = q + 22;
        } else {
            q = q + 1;
        }
    }
    if cnt < PL_PF_MIN {
        return 0;
    }
    q = 0;
    st = 0;
    while q + 22 <= n && st < RQ_CAP fuel RQ_CAP {
        st = st + 1;
        if load8(a + q) != 'e' || rq_eq_at(a, n, q, 22, bufaddr(pl_pf_name)) == 0 {
            q = q + 1;
            continue;
        }
        q = q + 22;
        // the next string opening with 0x
        let sc = 0;
        while q + 3 <= n && sc < RQ_CAP && (load8(a + q) != '"' || load8(a + q + 1) != '0' || load8(a + q + 2) != 'x') fuel RQ_CAP {
            sc = sc + 1;
            q = q + 1;
        }
        if q + 3 > n {
            break;
        }
        q = q + 3;
        let m = 0;
        let ok = 1;
        while q + 1 < n && m < PL_BUFCAP && load8(a + q) != '"' fuel PL_BUFCAP {
            let hi = hex_val(load8(a + q));
            let lo = hex_val(load8(a + q + 1));
            if hi > 15 || lo > 15 {
                ok = 0;
                break;
            }
            store8(pf + m, hi * 16 + lo);
            m = m + 1;
            q = q + 2;
        }
        if q + 1 < n && load8(a + q) != '"' {
            ok = 0;                  // past PL_BUFCAP bytes
        }
        if ok == 1 && m > 0 {
            keccak256(pf, m, bufaddr(pl_pfh));
            if pl_rec_post(pf, m, bufaddr(pl_pfh)) == 0 {
                break;
            }
            pl_n_pf = wadd(pl_n_pf, 1);
        }
    }
    return 0;
}

fn m_send_raw() -> u64 {
    pl_init();
    if rpc_np < 1 {
        return flt_no_more();
    }
    let n0 = rpc_pl[0];
    if n0 > 268435456 {
        return rpc_inv();            // never: a param lies in a request body
    }
    let n = rq_hex(rq_param(0, n0), n0, pl_bufp(), PL_BUFCAP);
    if n == 4294967295 {
        return rpc_inv();
    }
    if n == 0 {
        return rpc_fail(1, 32602, pm_empty, 24);
    }
    if pl_admit(n) != 0 {
        return 1;
    }
    return rj_hex(pl_tw(14), 32);
}

// node/rpc.tl's error message buffer (rpc_err_init's 4096 bytes).
@halts("unreviewed") @span(return, 4096) fn pl_emsgp() -> u64 {
    if rpc_emsg == 0 { exit(99); }
    return rpc_emsg;
}

// A transaction a peer gossiped (node/val_rpc.tl): admitted as
// eth_sendRawTransaction admits it, nothing answered. 1 admitted.
fn rpool_gossip_in(raw: u64, n: u64) -> u64 {
    pl_init();
    if n == 0 || n > PL_BUFCAP {
        return 0;
    }
    mem_copy(pl_buf, raw, n);
    pl_gadm = 1;
    let r = pl_admit(n);
    pl_gadm = 0;
    if r != 0 {
        if rpc_ecode == 32003 {
            pl_n_gfull = wadd(pl_n_gfull, 1);
        } else if rpc_emsg_n >= 5 && load8(pl_emsgp()) == 'n' && load8(pl_emsgp() + 1) == 'o' {
            pl_n_glow = wadd(pl_n_glow, 1);
        } else {
            pl_n_gother = wadd(pl_n_gother, 1);
        }
        return 0;
    }
    return 1;
}


// Admits the n bytes at pl_buf (their hash at pl_tw(14)): 0, else 1 with
// the error set (rpc_fail).
@grant(lanegap) fn pl_admit(n: u64) -> u64 {
    if pl_head_env() != 0 {
        return rpc_fail(1, 32000, pm_nostate, 24);
    }
    rs_pool_mark();
    pl_t = pl_decode(n);
    if pl_t >= POOL {
        return rs_refuse(32602, pm_decode, 40);
    }
    let h = pl_tw(14);
    pl_hash_in(n, h);
    // a peer's copy of a pooled transaction (the RPC or another peer
    // brought it first) is known before any recovery or validation
    if pl_gadm == 1 && pl_find_hash(h) != PL_NONE {
        pl_n_gknown = wadd(pl_n_gknown, 1);
        return rs_refuse(32000, pm_known, 16);
    }
    // a full pool refuses before the sender's recovery, the admission's
    // cost (at 15,000 tx/s into four validators a third of what reached a
    // full pool was recovered only to be refused); a replacement waits
    // until an entry leaves
    if pl_nfr == 0 {
        pl_n_full = wadd(pl_n_full, 1);
        return rs_refuse(32003, pm_full, 16);
    }
    // the sender the builder's sender cache holds for these bytes, a
    // peer's, or the one a front or recovery worker found (a 0x76
    // transaction's only from a front worker, and only for a primitive
    // secp256k1 signature: sighash.tl tx_direct_secp), else recovered here
    // (a keychain one's key id); a sender found here goes to the cache
    let rc = 99;
    if TxType(pool_o(pl_t)) != TxType.Tempo {
        rc = pl_sc_take(h, bufaddr(pl_from20));
        // a peer's transaction: the sender the peer's pool recovered
        // (node/val_rpc.tl pl_claim_take; never noted in the cache)
        if rc == 99 && pl_gadm == 1 {
            rc = pl_claim_take(h, bufaddr(pl_from20));
        }
    }
    if rc == 99 && tx_direct_secp(pl_t) == 1 {
        rc = pl_rec_take(h, bufaddr(pl_from20));
        if rc == IfRes.Ok {
            pl_sc_note(pl_t, h, bufaddr(pl_from20));
        }
    }
    if rc == 99 {
        rc = recover_sender(pl_t, bufaddr(pl_from20));
        if rc == IfRes.Ok {
            pl_sc_note(pl_t, h, bufaddr(pl_from20));
        }
    }
    if rc != IfRes.Ok {
        return rs_refuse(32000, pm_sig, 40);
    }
    if rpc_acct_known(bufaddr(pl_from20)) == 0 {
        return rs_refuse(32000, pm_nostate, 24);
    }
    // a lane this pool dropped a nonce of: refused before its execution
    pl_fields(pl_t);
    if pl_shed_new() == 1 && pl_find_slot(bufaddr(pl_from20)) == PL_NONE {
        pl_n_shed = wadd(pl_n_shed, 1);
        return rs_refuse(32003, pm_shed, 64);
    }
    if pl_validate(n) != 0 {
        rs_pool_release();
        return 1;
    }
    if pl_find_hash(h) != PL_NONE {
        return rs_refuse(32000, pm_known, 16);
    }
    let i = pl_find_slot(bufaddr(pl_from20));
    if i != PL_NONE {
        if pl_underpriced(i) == 1 {
            return rs_refuse(32000, pm_repl, 40);
        }
        // the replaced transaction leaves the block builder too
        pl_sink_del(pl_hashp(i));
        pl_remove(i);
    } else if pl_admit_room(n) != 0 {
        return rs_refuse(32003, pm_full, 16);
    }
    i = pl_free_slot();
    if i == PL_NONE {
        rs_pool_release();
        pl_n_full = wadd(pl_n_full, 1);
        pl_lost_newcomer();
        return rpc_fail(1, 32003, pm_full, 16);
    }
    if plf_kind != NonceKind.Expiring {
        pl_lost_fill(pl_lfpk(bufaddr(pl_from20), plf_kind, plf_nkp()), plf_nonce);
    }
    pl_put(i, n, h);
    rs_pool_release();
    pl_direct = i + 1;
    pl_place(i, pl_vsn);
    pl_fit(i);
    pl_announce_new();
    pl_direct = 0;
    return 0;
}


// ---- writing pooled transactions -------------------------------------------------

// Decodes entry i (rs_pool_mark first); its slot or POOL.
fn pl_open(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    mem_copy(pl_buf, pl_rawp(i), pl_len[i]);
    return pl_decode(pl_len[i]);
}

var pk_bh: [u8; 16] = "blockHash";
var pk_bn: [u8; 16] = "blockNumber";
var pk_bt: [u8; 16] = "blockTimestamp";
var pk_ti: [u8; 24] = "transactionIndex";
var pk_gp: [u8; 16] = "gasPrice";
var pl_tmp: u64;
var pl_zero: [u8; 32];

// The object at rj + at..rj_n in reth's pending form (fill_pending): null
// block hash, number and index, no block timestamp, and no gasPrice for the
// types without one of their own (keep_gp 0).
@halts("unreviewed") @span(return, RJ_CAP) fn pl_tmpp() -> u64 {
    if pl_tmp == 0 { exit(99); }
    return pl_tmp;
}
// pl_pending_form's scratch, mapped on first use (at startup by
// node/val_glue.tl nd_warm).
@total fn pl_tmp_buf() -> u64 {
    if pl_tmp == 0 {
        pl_tmp = nd_mmap(RJ_CAP); nd_pool_note(pl_tmp, RJ_CAP, ND_P_PL_TMP);
    }
    return 0;
}

fn pl_pending_form(at: u64, keep_gp: u64) -> u64 {
    pl_tmp_buf();
    let t = pl_tmpp();
    let b = rj_mem();
    let e = rj_n;
    if e > RJ_CAP || at > e {
        return 0;                    // never: rj_n stays within RJ_CAP
    }
    let p = at;
    let sk = 0;
    while p < e && sk < 8 && load8(b + p) != '{' fuel 8 {
        sk = sk + 1;
        p = p + 1;
    }
    if p >= e {
        return 0;
    }
    store8(t, '{');
    let o = 1;
    let q = rq_ws_i(b, e, p + 1);
    let first = 1;
    let nk = 0;
    while q < e && nk < 4096 && load8(b + q) == '"' fuel 4096 {
        nk = nk + 1;
        let ke = rq_str_end_i(b, e, q);
        if ke < q + 2 || ke > e {
            return 0;
        }
        let kn = wsub(wsub(ke, q), 2);
        let c = rq_ws_i(b, e, ke);
        if c >= e {
            return 0;
        }
        let vs = rq_ws_i(b, e, c + 1);
        let ve = rq_skip_i(b, e, vs);
        if ve <= c || ve > e {
            return 0;
        }
        let drop = rq_eq_at(b, e, q + 1, kn, pk_bt);
        if keep_gp == 0 && rq_eq_at(b, e, q + 1, kn, pk_gp) == 1 {
            drop = 1;
        }
        let nul = rq_eq_at(b, e, q + 1, kn, pk_bh) | rq_eq_at(b, e, q + 1, kn, pk_bn) | rq_eq_at(b, e, q + 1, kn, pk_ti);
        if drop == 0 {
            if first == 0 {
                store8(mem_sl(t, RJ_CAP, o, 1), ',');
                o = wadd(o, 1);
            }
            if nul == 1 {
                let kl = wsub(wadd(c, 1), q);
                mem_copy(mem_sl(t, RJ_CAP, o, kl), mem_sl(b, RJ_CAP, q, kl), kl);
                o = wadd(o, kl);
                mem_copy(mem_sl(t, RJ_CAP, o, 4), bufaddr(rj_lnull), 4);
                o = wadd(o, 4);
            } else {
                let vl = wsub(ve, q);
                mem_copy(mem_sl(t, RJ_CAP, o, vl), mem_sl(b, RJ_CAP, q, vl), vl);
                o = wadd(o, vl);
            }
            first = 0;
        }
        q = rq_ws_i(b, e, ve);
        if q < e && load8(b + q) == ',' {
            q = rq_ws_i(b, e, q + 1);
        }
    }
    store8(mem_sl(t, RJ_CAP, o, 1), '}');
    o = wadd(o, 1);
    mem_copy(mem_sl(b, RJ_CAP, p, o), mem_sl(t, RJ_CAP, 0, o), o);
    rj_n = wadd(p, o);
    return 0;
}

// The n bytes at pl_buf as a pending transaction object.
@span(h32, 32, from20, 20) fn pl_tx_json_buf(n: u64, h32: u64, from20: u64) -> u64 {
    rs_pool_mark();
    let t = pl_decode(n);
    if t >= POOL {
        rs_pool_release();
        return rj_null();
    }
    let at = rj_n;
    // no base fee: the effective gas price is the fee cap
    pl_fields(t);
    rx_kid_ok = tx_keyid(t, rx_kid);
    rpc_tx_json(t, h32, from20, bufaddr(pl_zero), 0, 0, 0, plf_mf);
    pl_pending_form(at, 1);
    rs_pool_release();
    return 0;
}

// Entry i as a pending transaction object.
fn pl_tx_json(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    mem_copy(pl_buf, pl_rawp(i), pl_len[i]);
    return pl_tx_json_buf(pl_len[i], pl_hashp(i), pl_fromp(i));
}

// Announcements: each transaction that entered pending, kept (bytes, hash,
// sender) for full pending filters, which report it after it may have left
// the pool (reth's listener holds the transaction). A ring of PL_AN entries
// over PL_ABYTES bytes; the handle is its number + 1.
const PL_AN = 4096;
const PL_ANB = 131072;         // PL_AN * 32: pla_hash's and pla_from's bytes
const PL_ABYTES = 33554432;
var pla_off: [Off; PL_AN];
var pla_len: [Len; PL_AN];
var pla_hash: u64;
var pla_from: u64;
var pla_ring: u64;
var pla_seq: u64;
var pla_pos: u64;

// direct: i entered pending as it was added (reth's full listener reports
// only those; a promotion reaches the hash listener alone).
var pl_direct: u64;                // the entry m_send_raw just added + 1
// pla_ring and the buffers made with it, on first use.
@total @once fn pla_ring_once() -> u64 {
    if pla_ring == 0 {
        pla_ring = nd_mmap(PL_ABYTES);
        pla_hash = nd_mmap(PL_ANB);
        pla_from = nd_mmap(PL_ANB);
    }
    return 0;
}

fn pl_announce(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    pl_sink_new = 1 - pl_gsp[i];
    pl_gsp[i] = 1;
    pl_sink_from = pl_fromp(i);
    pl_sink_miss = 0;
    pl_sink_peer = pl_gadm == 1 && pl_direct == i + 1;   // the entries it promoted still go out
    let rn_i = pl_len[i];
    pl_sink_add(pl_rawn(i, rn_i), rn_i, pl_hashp(i));
    if pl_sink_miss == 1 && pl_sink_new == 1 {
        pl_gsp[i] = 0;
    }
    pl_sink_new = 0;
    pl_sink_from = 0;
    pl_sink_peer = 0;
    if pl_direct != i + 1 {
        rpc_pending_add(pl_hashp(i), 0);
        return 0;
    }
    pla_ring_once();
    let n = pl_len[i];
    if n > PL_BUFCAP {
        exit(99);                  // never: pl_put copied the entry out of pl_buf
    }
    if pla_pos % PL_ABYTES + n > PL_ABYTES {
        pla_pos = wmul(wadd(pla_pos / PL_ABYTES, 1), PL_ABYTES);
    }
    let e = pla_seq % PL_AN;
    pla_off[e] = pla_pos;
    pla_len[e] = n;
    mem_copy(pla_ring + pla_pos % PL_ABYTES, pl_rawp(i), n);
    mem_copy(pla_hash + e * 32, pl_hashp(i), 32);
    mem_copy(pla_from + e * 32, pl_fromp(i), 20);
    pla_pos = wadd(pla_pos, n);
    pla_seq = wadd(pla_seq, 1);
    rpc_pending_add(pl_hashp(i), pla_seq);
    return 0;
}

// A full pending filter's entry (node/rpc_filter.tl, node/rpc_ws.tl) by its
// handle: null once the ring has dropped it.
@total @span(h32, 32) fn rpc_pending_tx_json(hd: u64, h32: u64) -> u64 {
    if hd == 0 || hd > pla_seq {
        return rj_null();
    }
    if pla_seq - hd >= PL_AN {
        return rj_null(); // the ring has dropped it: pla_seq - (hd - 1) > PL_AN
    }
    let d = hd - 1;
    let e = d % PL_AN;
    // Each mapping is checked right before its use (pl_announce maps the
    // ring before the first handle, pl_init maps pl_buf; nothing unmaps
    // them): calls may store them as far as check0 knows.
    if pla_hash == 0 {
        return rj_null();
    }
    let hh = mem_sl(pla_hash, PL_ANB, e * 32, 32);
    if mem_eq(hh, h32, 32) == 0 {
        return rj_null();
    }
    let off = pla_off[e];
    if off > pla_pos {
        return rj_null(); // never: an entry starts before the ring's end
    }
    if pla_pos - off > PL_ABYTES {
        return rj_null();
    }
    let n = pla_len[e];
    if n > PL_BUFCAP {
        return rj_null(); // never: entries are pool transactions
    }
    if pl_buf == 0 {
        return rj_null();
    }
    let dst = mem_sl(pl_buf, PL_BUFCAP, 0, n);
    if pla_ring == 0 {
        return rj_null();
    }
    let src = mem_sl(pla_ring, PL_ABYTES, off % PL_ABYTES, n);
    if pla_from == 0 {
        return rj_null();
    }
    let fr = mem_sl(pla_from, PL_ANB, e * 32, 32);
    ex_copy_s(dst, src, n);
    return pl_tx_json_bufl(n, hh, fr);
}
@span(h32, 32, from20, 32) @pre(n <= PL_BUFCAP) fn pl_tx_json_bufl(n: u64, h32: u64, from20: u64) -> u64 { return pl_tx_json_buf(n, h32, from20); }

// eth_getTransactionCount at "pending" (node/rpc.tl): the account nonce n
// past the sender's pooled transactions at n, n + 1, ... (reth's highest
// consecutive transaction + 1).
@span(a20, 20) fn rpool_pending_nonce(a20: u64, n: u64) -> Nonce {
    if pl_ready == 0 || pl_count == 0 {
        return n;
    }
    let z = pl_tw(4);
    let i = 0;
    while i < 32 fuel 32 {
        store8(z + i, 0);
        i = i + 1;
    }
    let k = 0;
    while k < PL_N && pl_has_nonce(a20, NonceKind.Proto, z, n) == 1 fuel PL_N {
        k = k + 1;
        n = wadd(n, 1);
    }
    return n;
}

// A pooled transaction's raw bytes by hash: its length (rpool_rawp its
// bytes), 0 when the pool does not hold it.
var rpool_rawp: u64;
@span(h32, 32) fn rpool_raw(h32: u64) -> u64 {
    if pl_ready == 0 || pl_count == 0 {
        return 0;
    }
    let i = pl_find_hash(h32);
    if i >= PL_N {
        return 0; // PL_NONE (a slot is always below PL_N)
    }
    rpool_rawp = pl_rawp(i);
    return pl_len[i];
}

// eth_getTransactionByHash for a pooled transaction: 1 when written.
@span(h32, 32) fn rpool_tx_by_hash(h32: u64) -> u64 {
    if pl_ready == 0 || pl_count == 0 {
        return 0;
    }
    let i = pl_find_hash(h32);
    if i == PL_NONE {
        return 0;
    }
    pl_tx_json(i);
    return 1;
}

// ---- txpool_* ----------------------------------------------------------------------

var pl_ord: [u64; PL_N];
var pl_ordn: u64;
var pl_ns1: [u8; 24];
var pl_ns2: [u8; 24];

@total @span(b, 24) fn pl_nstr(v: u64, b: u64) -> u64 {
    let p = 1;
    let n = 0;
    let d = 0;
    while d < 19 && p <= 1000000000000000000 && v / p >= 10 fuel 19 {
        d = d + 1;
        p = p * 10;
    }
    while p > 0 && n < 20 fuel 20 {
        store8(b + n, '0' + v / p % 10);
        n = n + 1;
        p = p / 10;
    }
    return n;
}

// Entry a sorts before entry b: sender bytes, then the nonce as a string
// (reth's BTreeMap<Address, BTreeMap<String, _>>); equal keys by arrival.
fn pl_before(a: u64, b: u64) -> u64 {
    if a >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if b >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    let k = 0;
    while k < 20 fuel 20 {
        let x = load8(pl_fromp(a) + k);
        let y = load8(pl_fromp(b) + k);
        if x != y {
            return x < y;
        }
        k = k + 1;
    }
    let n1 = pl_nstr(pl_nonce[a], bufaddr(pl_ns1));
    let n2 = pl_nstr(pl_nonce[b], bufaddr(pl_ns2));
    let j = 0;
    while j < n1 && j < n2 && j < 24 fuel 24 {
        if pl_ns1[j] != pl_ns2[j] {
            return pl_ns1[j] < pl_ns2[j];
        }
        j = j + 1;
    }
    if n1 != n2 {
        return n1 < n2;
    }
    return pl_seq[a] < pl_seq[b];
}

fn pl_same_key(a: u64, b: u64) -> u64 {
    if a >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    if b >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    return mem_eq(pl_fromp(a), pl_fromp(b), 20) == 1 && pl_nonce[a] == pl_nonce[b];
}

// The entries of subpool sub (and sender a20 when not 0), sorted, the later
// of two at the same sender and nonce kept (a map insert).
@span(a20, 20) fn pl_collect(sub: u64, one: u64, a20: u64) -> u64 {
    pl_ordn = 0;
    let i = 0;
    while i < pl_hw && i < PL_N fuel PL_N {
        if pl_used[i] == 1 && pl_sub[i] == sub && pl_ordn < PL_N && (one == 0 || mem_eq(pl_fromp(i), a20, 20) == 1) {
            let j = pl_ordn;
            while j > 0 && j < PL_N && pl_before(i, pl_ord[j - 1]) == 1 fuel PL_N {
                pl_ord[j] = pl_ord[j - 1];
                j = j - 1;
            }
            if j >= PL_N {
                exit(99);               // never: j <= pl_ordn < PL_N
            }
            pl_ord[j] = i;
            pl_ordn = wadd(pl_ordn, 1);
        }
        i = i + 1;
    }
    // keep the last of each equal key
    let o = 0;
    let k = 0;
    while k < pl_ordn && k < PL_N fuel PL_N {
        let dup = 0;
        if k + 1 < pl_ordn && k + 1 < PL_N {
            dup = pl_same_key(pl_ord[k], pl_ord[k + 1]);
        }
        if dup != 1 {
            if o > k {
                exit(99);               // never: o counts the kept of k
            }
            pl_ord[o] = pl_ord[k];
            o = o + 1;
        }
        k = k + 1;
    }
    pl_ordn = o;
    return 0;
}

var pl_cs: [u8; 48];
var pl_csh: [u8; 32];
// The EIP-55 form of a20 into pl_cs (0x + 40).
@span(a20, 20) fn pl_checksum(a20: u64) -> u64 {
    let i = 0;
    while i < 20 fuel 20 {
        pl_cs[2 + 2 * i] = hex_nib(load8(a20 + i) >> 4);
        pl_cs[3 + 2 * i] = hex_nib(load8(a20 + i) & 15);
        i = i + 1;
    }
    keccak256(bufaddr(pl_cs) + 2, 40, bufaddr(pl_csh));
    pl_cs[0] = '0';
    pl_cs[1] = 'x';
    i = 0;
    while i < 40 fuel 40 {
        let hb = pl_csh[i / 2];
        let nb = hb >> 4;
        if i % 2 == 1 {
            nb = hb & 15;
        }
        let c = pl_cs[2 + i];
        if nb >= 8 && c >= 'a' {
            pl_cs[2 + i] = c - 32;
        }
        i = i + 1;
    }
    return 0;
}

fn pl_key_cs(a20: u64) -> u64 {
    pl_checksum(a20);
    if rj_need == 1 {
        rj_b(',');
    }
    rj_b('"');
    rj_raw(bufaddr(pl_cs), 42);
    rj_b('"');
    rj_b(':');
    rj_afterkey = 1;
    rj_need = 1;
    return 0;
}

fn pl_key_nonce(v: u64) -> u64 {
    let n = pl_nstr(v, bufaddr(pl_ns1));
    if n > 24 {
        exit(99);                    // never: pl_nstr writes at most 24
    }
    if rj_need == 1 {
        rj_b(',');
    }
    rj_b('"');
    rj_raw(bufaddr(pl_ns1), n);
    rj_b('"');
    rj_b(':');
    rj_afterkey = 1;
    rj_need = 1;
    return 0;
}

// The summary of entry i: "<to>: <value> wei + <gas> gas × <price> wei".
fn pl_inspect_one(i: u64) -> u64 {
    if i >= PL_N {
        exit(99);                  // never: slots are below PL_N
    }
    rs_pool_mark();
    let t = pl_open(i);
    pl_m_reset();
    if t < POOL {
        let s = pool_v(t);
        let ty = TxType(pool_o(t));
        let tof = 0;
        let vf = 0;
        if ty == TxType.Legacy {
            tof = fld(s, 3);
            vf = fld(s, 4);
        } else if ty == TxType.Eip2930 {
            tof = fld(s, 4);
            vf = fld(s, 5);
        } else if ty == TxType.Tempo {
            let cl = fld(s, 4);
            if pool_l(cl) > 0 {
                let c0 = pool_v(cl);
                tof = fld(c0, 0);
                vf = fld(c0, 1);
            }
        } else {
            tof = fld(s, 5);
            vf = fld(s, 6);
        }
        if tof != 0 && pool_l(tof) == 20 {
            pl_m_hex(pool_span(tof, 20), 20);
        } else {
            pl_m_lit(bufaddr(pm_create), 24);
        }
        pl_m_lit(bufaddr(pm_arrow), 8);
        let z = 0;
        while z < 32 fuel 32 {
            store8(pl_tw(9) + z, 0);
            z = z + 1;
        }
        if vf != 0 {
            pad32(vf, pl_tw(9));
        }
        pl_m_dec256(pl_tw(9));
        pl_m_lit(bufaddr(pm_wei), 16);
        pl_m_dec(pl_gas[i]);
        pl_m_lit(bufaddr(pm_gasx), 16);
        pl_m_dec(pl_mf[i]);
        pl_m_lit(bufaddr(pm_wei2), 8);
    }
    rs_pool_release();
    let n = pl_mn;
    if n > 4096 {
        n = 4096;
    }
    return rj_str(pl_msgp(), n);
}

// One subpool as {sender: {nonce: value}} (inspect: summaries).
fn pl_sub_json(sub: u64, inspect: u64) -> u64 {
    pl_collect(sub, 0, bufaddr(pl_qa));
    rj_obj();
    let k = 0;
    while k < pl_ordn && k < PL_N fuel PL_N {
        let i = pl_ord[k];
        if i >= PL_N {
            exit(99);                   // never: pl_collect sorts slots
        }
        if k == 0 || mem_eq(pl_fromp(i), pl_fromp(pl_ord[k - 1]), 20) == 0 {
            if k > 0 {
                rj_end_obj();
            }
            pl_key_cs(pl_fromp(i));
            rj_obj();
        }
        pl_key_nonce(pl_nonce[i]);
        if inspect == 1 {
            pl_inspect_one(i);
        } else {
            pl_tx_json(i);
        }
        k = k + 1;
    }
    if pl_ordn > 0 {
        rj_end_obj();
    }
    rj_end_obj();
    return 0;
}

fn m_txpool(inspect: u64) -> u64 {
    pl_init();
    rj_obj();
    rj_key(rk_pending_p);
    pl_sub_json(PL_PENDING, inspect);
    rj_key(rk_queued_p);
    pl_sub_json(PL_QUEUED, inspect);
    rj_end_obj();
    return 0;
}

fn m_txpool_status() -> u64 {
    pl_init();
    let p = pl_scn(PL_PENDING);
    let q = 0;
    if pl_count > p {
        q = pl_count - p;
    }
    rj_obj();
    rj_key(rk_pending_p);
    rj_qty(p);
    rj_key(rk_queued_p);
    rj_qty(q);
    rj_end_obj();
    return 0;
}

var pl_qa: [u8; 32];
var pm_strlen: [u8; 48] = "invalid string length at line 1 column ";
fn m_txpool_from() -> u64 {
    pl_init();
    if rpc_np < 1 {
        return flt_no_more();
    }
    let n = rpc_pl[0];
    if n > 268435456 {
        return rpc_inv();            // never: a param lies in a request body
    }
    let a = rq_param(0, n);
    if rq_hex(a, n, bufaddr(pl_qa), 20) != 20 {
        if n >= 2 && load8(a) == '"' && load8(mem_sl(a, n, n - 1, 1)) == '"' && n != 44 {
            // serde's Address: a string of the wrong length
            pl_m_reset();
            pl_m_lit(bufaddr(pm_strlen), 48);
            let col = n;
            let ae = wadd(a, n);
            if rpc_req_base != 0 && ae > rpc_req_base {
                col = ae - rpc_req_base;
            }
            pl_m_dec(col);
            rpc_inv();
            let mn = pl_mn;
            if mn > 4096 {
                mn = 4096;
            }
            rpc_set_data(pl_msgp(), mn);
            rpc_edata_str = 1;
            return 1;
        }
        return rpc_inv();
    }
    rj_obj();
    let sub = PL_PENDING;
    while sub <= PL_QUEUED fuel 2 {
        if sub == PL_PENDING {
            rj_key(rk_pending_p);
        } else {
            rj_key(rk_queued_p);
        }
        pl_collect(sub, 1, bufaddr(pl_qa));
        rj_obj();
        let k = 0;
        while k < pl_ordn && k < PL_N fuel PL_N {
            let i = pl_ord[k];
            if i >= PL_N {
                exit(99);               // never: pl_collect sorts slots
            }
            pl_key_nonce(pl_nonce[i]);
            pl_tx_json(i);
            k = k + 1;
        }
        rj_end_obj();
        sub = sub + 1;
    }
    rj_end_obj();
    return 0;
}

// Called from rpc_dispatch (node/rpc.tl): 1 when m is a pool method, its
// answer's return in rpc_extra_ret.
@roots(report) @span(m, mn) fn rpc_pool(m: u64, mn: u64) -> u64 {
    if mn > 65536 {
        return 0;                   // no pool method's name
    }
    if rq_eq(m, mn, rn_sendRaw) == 1 { rpc_extra_ret = m_send_raw(); return 1; }
    if rq_eq(m, mn, rn_txpStatus) == 1 { rpc_extra_ret = m_txpool_status(); return 1; }
    if rq_eq(m, mn, rn_txpContent) == 1 { rpc_extra_ret = m_txpool(0); return 1; }
    if rq_eq(m, mn, rn_txpContentFrom) == 1 { rpc_extra_ret = m_txpool_from(); return 1; }
    if rq_eq(m, mn, rn_txpInspect) == 1 { rpc_extra_ret = m_txpool(1); return 1; }
    return 0;
}

// ---- the front workers' staging (node/rpc_workers.tl rfr_start) ----

// node/rpc.tl rpc_dispatch in a front worker (its state is
// node/rpc_workers.tl's rfr_ globals; it lives here, beside pl_decode,
// which checked code cannot call): staging (rfr_ph 1), an
// eth_sendRawTransaction call's checks as m_send_raw makes them before
// admission, then its bytes, hash and sender staged in its ring entry at
// rfr_base + rfr_ns (node/rpc_fw.tl rfr_ent); any other method sends the
// request to the validator. Answering (2): the staged call's answer from
// the validator (with rfr_all, every call was staged: no second hex decode).
@span(m, mn) @pre(mn <= 65536) fn rfr_dispatch(m: u64, mn: u64) -> u64 {
    if rq_eq(m, mn, rn_sendRaw) == 0 {
        rfr_main = 1;
        return rpc_fail(1, 32601, rm_nometh, 24);
    }
    if rfr_ph == 2 && rfr_all == 1 {
        return rfr_reply();
    }
    rfr_ci = wadd(rfr_ci, 1);
    pl_init();
    if rpc_np < 1 {
        return flt_no_more();
    }
    let pn = rpc_pl[0];
    if pn > 268435456 || pl_buf == 0 {
        return rpc_inv();   // never: a request is at most RH_BUF bytes; pl_init maps pl_buf
    }
    let n = rq_hex(rq_param(0, pn), pn, pl_buf, PL_BUFCAP);
    if n == 4294967295 {
        return rpc_inv();
    }
    if n == 0 {
        return rpc_fail(1, 32602, pm_empty, 24);
    }
    if rfr_ph == 1 {
        if rfr_shed == 1 {
            let hs = rfr_hdr(rwp_ms);
            mem_st64(hs, 16, 2, wadd(mem_ld64(hs, 16, 2), 1));
            return rpc_fail(1, 32003, pm_full, 16);
        }
        if rfr_main == 1 || rfr_again == 1 {
            return 1;
        }
        if n > RFR_RAW || rfr_ns == RFR_MAXB {
            rfr_main = 1;
            return 1;
        }
        if rfr_ns >= rfr_room {
            rfr_again = 1;
            return 1;
        }
        let i = wadd(rfr_base, rfr_ns);
        let e = rfr_ent(rwp_ms, i);
        rfr_ns = rfr_ns + 1;
        store64(e, n);
        store64(e + 8, 0);
        mem_copy(e + RFR_EBYTES, pl_buf, n);
        keccak256(pl_buf, n, e + 16);
        // the sender and the admission's stateless part (node/rpc_fw.tl fw_sender)
        rs_pool_mark();
        fw_sender(pl_decode(n), i);
        rs_pool_release();
        // the answer if the validator admits it (rfr_reply's): the front
        // worker keeps the request's (node/rpc_fw.tl fw_pacell)
        return rj_hex(e + 16, 32);
    }
    return rfr_reply();
}


// The pool's mappings at startup, before the node's first fork
// (node/val_glue.tl nd_warm): pl_maps, the index tables and the prefetch
// buffer, each untouched until used. pl_init still runs on first use, in
// the process that uses the pool.
@init fn pl_static_init() -> u64 {
    pl_maps();
    pl_ix_map();
    pl_pfb_map();
    return 0;
}

unitless pl_hash "the address of a table of PL_N 32-byte transaction hashes, not one hash";
unitless pl_envw.off "a byte offset into the env, kept u64: this small accessor is inlined at callers passing const offsets, and tl0c binds a const argument only to a parameter spelled u64 (a unit here changes the ELF)";
unitless pl_xenv_set.off "a byte offset into the env, kept u64: this small setter is inlined at callers passing const offsets, and tl0c binds a const argument only to a parameter spelled u64 (a unit here changes the ELF)";
unitless pla_hash "the address of a table of PL_AN 32-byte transaction hashes, not one hash";
unitless pl_key_nonce "writes the nonce key as a JSON object key and returns 0, not a nonce";
