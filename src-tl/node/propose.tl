// vt_node_propose: builds this validator's block on a parent (node lane).
//
//   vt_node_propose(parent, view, ts_ms, out) -> 1 wrote the new block's
//   32-byte digest at out (its bytes are kept as a verified candidate, so
//   vt_node_block / vt_node_verify / vt_node_finalized find them), 0 none.
//
// It follows tempo's payload builder (crates/consensus/src/consensus/
// application/impl.rs build, crates/payload/builder): the header timestamp
// is ts_ms (at least the parent's + 1 ms), split into seconds and the
// millisecond part; gas limit the parent's; general / shared gas limits by
// the fork rules (imp_header_alone); base fee imp_next_base_fee;
// beneficiary vt_fee_recipient (from T14 the proposer's ValidatorConfigV2
// fee recipient: pr_fee_own); extra data vt_extra (vt_extra_n bytes: the
// DKG dealer log or outcome the validator glue sets, empty when 0); zero
// mix hash, nonce and parent beacon root; empty withdrawals; requests hash
// of no requests (sha256 of the empty string); consensus context
// (vt_ctx_epoch, view, vt_ctx_pview, vt_ctx_leader = this validator's key).
// No subblock section: tempo removed subblocks (tempo #7449), and from T4
// its executor refuses the subblocks metadata system tx and every tx on a
// subblock nonce key, so the mempool refuses those too.
//
// Selection (pr_select), over the mempool's nonce lanes in arrival order.
// Each new entry is decoded once on its own (pr_classify: one transaction whose
// EIP-2718 encoding is its bytes, neither a system nor a subblock tx); its
// sender is recovered once and handed to the execution as an import.tl
// sender hint. An entry is taken while the block's gas fits as tempo's
// builder checks it: the sum of the taken transactions' gas limits within
// the block gas limit, that of the non-payments (is_payment v1, v2 from
// T5, v3 from T15) within the general gas limit, and the block under
// PR_CAP bytes. Before that, the checks tempo's pool makes from state, read
// at the parent, so such an entry is never executed:
//   nonce lanes: the account nonce (any tx but a 0x76 one with a nonce
//     key) or a 2D nonce (0x76 with a nonce key: NonceManager
//     nonces[sender][key]). An entry is taken at its lane's nonce plus the
//     lane's entries taken before it; one below the lane's nonce in the
//     parent state is skipped (used), and dropped only when the parent is
//     the finalized tip (an unfinalized ancestor that used it may still be
//     nullified, and then it is needed again). The lanes persist across
//     builds (pr_link, as entries are classified): each holds its entries
//     sorted by nonce, so a selection reads each lane's nonce once and
//     touches only the entries at its next nonces, merging the lanes by the
//     arrival of each one's next entry (a min-heap), which takes entries
//     that arrived in any order in nonce order at the arrival of the
//     earlier one, as one pass that parked the later one did;
//   expiring nonces (0x76, nonce key 2^256-1, from T1): valid_before set,
//     after the block's timestamp and at most 30 s (300 s from T11) ahead
//     (else held), nonce 0 before T12, and the replay hash not seen in
//     NonceManager (else skipped, dropped as above); any 0x76 tx: held before valid_after,
//     dropped from valid_before;
//   the fee: the fee payer (the sender, or the account a 0x76
//     fee_payer_signature recovers; an invalid one, or from T2 the
//     sender's own, is refused) has a balance in the fee token that covers
//     max_fee = ceil(gas_limit * max_fee_per_gas / 1e12) (handler.tl
//     hd_fee_check), the token resolved as hd_resolve_token does: the 0x76
//     fee_token, else the token a setUserToken call to the fee manager sets
//     (not 0x76), else the payer's stored token, else the TIP-20 its
//     transfers name (a 0x76 tx's only when the sender pays), else a DEX
//     swap's tokenIn (a 0x76 tx's only call), else pathUSD (from T13
//     pathUSD or OUSD, whichever covers). An entry that fails is held;
//   the access key of a keychain-signed 0x76 tx (prepare_keychain): one
//     the tx authorizes itself has the fee within its inline limit for the
//     fee token; any other is stored for the sender, not revoked, not
//     expired at the block's timestamp and of the signature's type, and
//     when it enforces limits and the sender pays, the fee collected
//     (ceil(gas_limit * effective gas price / 1e12) at the block's base
//     fee) is within its spending limit for the fee token (periodic
//     limits as authorize_transfer resets them). An entry that fails is
//     held, one with a revoked or expired key dropped as for nonces
//     (vt_n_build_fee counts both checks).
//
// Build (pr_build): the block is executed once over the parent's overlay
// (vt_rewind, then the unfinalized ancestors) in build mode (import.tl
// imp_build with imp_b_skip): a transaction that does not import is left
// out (struck in the mempool, mp_strike) and execution goes on, as tempo's
// builder skips one; from the first transaction that starts after the
// build deadline (vt_build_ms after vt_node_propose began, 0 none) the rest
// wait for a later block. The block is sealed with the transactions that
// executed and the gas used, receipts root, logs bloom and state root of
// that execution, and goes through vt_node_verify like a peer's. Should a
// block with skipped transactions not verify, or the execution fail, it is
// built again the old way (pr_build_retry: strike the bad tx and execute
// again without it, up to PR_TRIES times, then empty; vt_n_build_fallback).
// pr_ms is the last build's time in ms.

@deterministic;

var vt_fee_recipient: u64;  // 20 bytes (zero by default; from T14 pr_fee_own's)
var pr_fr: [u8; 32];        // pr_fee_own: the proposer's fee recipient (20)
var vt_n_fee_own: u64;      // T14+ builds whose beneficiary pr_fee_own set
var vt_n_fee_none: u64;     // ... whose proposer had no fee recipient (the block is invalid)
var vt_extra: u64;          // extra data of the next proposal (set by the glue)
var vt_extra_n: u64;
var vt_build_ms: Millis;    // build deadline in ms (0: none; set by the glue)
var vt_build_maxtx: u64;    // seal after this many executed txs (0: no cap; drivers)
var vt_sel_ms: Millis;      // the selection's own time budget in ms (0: none; set by the glue)
var vt_self_check: u64;     // 1: verify each own block as a peer's (drivers)
var pr_b_ts: Millis;        // pr_begin's header timestamp (ms)
var pr_b_n: u64;            // and its unfinalized ancestors
var pr_buf: u64;
var pr_p: u64;
var pr_stk: [u64; 16];
var pr_sp: u64;
var pr_ready: u64;
var pr_zero: [u8; 256];     // 256 zero bytes
var pr_rh: [u8; 32];        // 32: sha256("")
var pr_eroot: [u8; 32];     // 32: keccak(0x80)
var pr_eomm: [u8; 32];      // 32: keccak(0xc0)
var vt_n_propose: u64;
var vt_n_propose_fail: u64;
var vt_propose_code: u64;
const PR_CAP = 8388608;            // block bytes: reth's MAX_RLP_BLOCK_SIZE, tempo's cap
const PR_MAXTX = 32768;              // selected txs a block (PR_CAP and the build deadline end it sooner)
const PR_TRIES = 24;
const PR_CC = 4096;                 // selection balance cache entries (power of 2)
const PR_CC_W = 48;                 // entry: token 20, holder 20, generation 8
var pr_cck: u64;
var pr_ccv: u64;                    // PR_CC x 32: the balances
var pr_ccgen: u64;                  // this selection's generation (0 never used)
const PR_FUEL = 26;
var pr_sel: [u64; PR_MAXTX];       // the block's mempool slots, in order
var pr_sel2: [u64; PR_MAXTX];      // the last build's, to compare
const PR_ROUNDS = 3;               // builds again after struck txs
const PR_GAS_OVER = 16;            // selection: gas limits up to 16 blocks' worth
var pr_strict: u64;                // 1: select by gas limits exactly (fallback)
var pr_nsel: u64;
var pr_g: [u64; MP_N];             // per mempool slot: gas limit,
var pr_pay: [u64; MP_N];           // is_payment and the fork it was
var pr_hf: [u64; MP_N];            // classified under (+ 1)
var pr_txroot: [u8; 32];           // 32
var pr_sr: [u8; 32];               // 32: built state root
var pr_rr: [u8; 32];               // 32: built receipts root
var pr_bl: [u8; 256];              // 256: built logs bloom
var pr_gas: Gas;
var pr_t0: u64;                    // vt_node_propose's start (imp_now_ms)
var pr_ms: Millis;                 // the last build's time (ms)
var pr_ms_sel: u64;                // of it: the first selection's (ms)
var pr_ms_exec: u64;               // of it: build execution (imp_execute, ms)
var pr_us_exec: u64;               // the same in us, the roots apart (imp_b_root_us)
var pr_ins_exec: u64;              // the last build's execution without its roots, in instructions (node/import.tl imp_ins_now; 0 without the counter)
var pr_ins_x0: u64;                // the counter at its start
var pr_fx_kid: u64;                // 1 in the forked child (pr_fx_child)
// 1: pr_fx_take's next call loads the overlay of the child's block, which
// it finds again by the block's digest (pr_fx + 136), never by a slot kept
// across calls: the slot may have been dropped and reused meanwhile. A
// flag, so a slot index stored here does not compile.
@range(1) var pr_fx_ps: u64;
// The build's stages in us (pr_begin zeroes them; a forked child's come
// back through its header, an inline speculative build's through
// pr_sp_stg): PR_G_CLS the selection's classification of new arrivals,
// PR_G_LRES its lanes' nonce reads at the parent (pr_lresolve, sampled), PR_G_MERGE
// its merge, PR_G_ROOT the execution's receipts and state roots (part of
// pr_ms_exec), PR_G_SEAL the seal (pr_seal), and PR_G_LANES the lanes the
// selection read (a count). The glue prints them on its P lines.
const PR_G_CLS = 0;
const PR_G_LRES = 1;
const PR_G_MERGE = 2;
const PR_G_ROOT = 3;
const PR_G_SEAL = 4;
const PR_G_LANES = 5;
const PR_G_N = 6;
var pr_stg: [u64; PR_G_N];
var pr_sp_stg: [u64; PR_G_N];
var pr_pre: u64;                   // the last proposal: 0 built in vt_node_propose, 1 by a forked child, 2 between messages
var pr_skipped: u64;               // txs the last execution struck
var pr_b_dl: u64;                  // the last pr_build's deadline (imp_now_ms; 0 none)
var pr_b_xms: u64;                 // and its execution's ms
var vt_n_prop_tx: u64;             // transactions in blocks built
var vt_n_prop_txblk: u64;          // blocks built with transactions
var vt_n_build_retry: u64;         // executions repeated without a struck tx
var vt_n_build_empty: u64;         // builds that fell back to an empty block
var vt_n_build_gas: u64;           // entries left out for gas (per build)
var vt_n_build_stale: u64;         // dropped: nonce below its lane's
var vt_n_build_early: u64;         // left out above the sender's nonce: kept, not struck (pr_strike)
var vt_n_build_gap: u64;           // entries parked for a nonce ahead (once each)
var vt_n_build_skip: u64;          // left out by the execution (struck)
var vt_n_build_cut: u64;           // left for a later block by the deadline
var vt_n_build_fee: u64;           // held: the fee token balance (once each)
var vt_n_build_time: u64;          // held: valid_after / expiring window (once each)
var vt_n_build_basefee: u64;       // held: max fee per gas below the base fee (once each)
var vt_n_build_expired: u64;       // dropped: valid_before passed, expiring replay
var vt_n_build_fallback: u64;      // builds done again by re-execution
var vt_build_ms_max: u64;          // the slowest build (ms)
// The build's work per transaction, measured on builds of PR_EST_MIN or
// more and on capped ones (else a cold build pins the cap; docs/REAL_STATE.md)
// (moving averages, ns): what the execution takes
// (pr_xns) and what the rest of the build takes after it (pr_zns: the
// transactions root, sealing, the block's encoding). The selection takes
// only as many transactions as these say fit in what is left of
// vt_build_ms, and the execution stops early enough to seal in time.
const PR_EST_MIN = 256;
// Until they measured a build (pr_xns 0), a selection takes at most
// PR_COLD transactions: with no cap a validator that came up to a full
// pool selected all of it (100,000 transfers), setting up that block took
// the whole deadline, the execution then sealed one transaction, and a
// one-transaction build measures nothing (under PR_EST_MIN), so every
// later build of that validator did the same: three of four validators
// proposed one-transaction blocks for the whole run.
const PR_COLD = 4096;
var pr_xns: u64;
var pr_zns: u64;
var pr_mns: u64;                   // the selection's merge per transaction taken (ns)
var pr_selcap: u64;                // the last selection's cap (0: none)
var vt_n_sel_full: u64;            // selections that stopped with the block full
var vt_n_sel_cap: u64;             // selections that stopped at the time-fitted cap
var vt_n_sel_slow: u64;            // selections that stopped at vt_sel_ms
var vt_n_sel_cc: u64;              // balance reads the selection cache saved
// Per mempool slot (pr_classify): its sender (pr_hs 1: recovered), its
// nonce lane (pr_nchk a PrNonce, pr_non the nonce, pr_nkey a 2D key), the 0x76
// validity window, an expiring nonce's replay hash and the fee check
// (pr_fk a PrFee, pr_ftok, pr_maxw); pr_mark: pr_bid when taken.
enum PrNonce {
    None,
    Acct,
    TwoD,
    Exp,
}
enum PrFee {
    None,               // not checked
    Fixed,              // the token in pr_ftok
    Infer,              // the stored token, else pr_ftok, else the fallback
    Fall,               // the stored token, else the fallback
    Dex,                // the stored token, else pr_ftok (a DEX swap's tokenIn), else the fallback
}
// The access key check (pr_kc a PrKey): an existing key of the sender's
// (pr_kid, its signature type pr_kty, pr_kka 1 with a key authorization),
// or a key the tx authorizes itself with inline limits (pr_kl entries of
// pr_klim: token, limit word).
enum PrKey {
    None,
    Key,
    Inline,
}
const PR_KL = 4;
var pr_from: u64;                  // MP_N * 32
var pr_hs: [u64; MP_N];
var pr_nchk: [PrNonce; MP_N];
var pr_non: [u64; MP_N];
var pr_nkey: u64;                  // MP_N * 32
var pr_va: [u64; MP_N];
var pr_vb: [u64; MP_N];
var pr_xh: u64;                    // MP_N * 32
// 0, or MP_N * 128 (rcw_take_cls): a recovery worker's seen slot of an
// expiring entry's replay hash, the slot's hashed key, that replay hash and
// the mempool hash it came with (node/handler.tl hd_seen_at)
var pr_xs: u64;
var pr_fk: [PrFee; MP_N];
var pr_ftok: u64;                  // MP_N * 32
var pr_maxw: u64;                  // MP_N * 32: a word
var pr_payer: u64;                 // MP_N * 32: the fee payer
var pr_kc: [PrKey; MP_N];
var pr_kid: u64;                   // MP_N * 32
var pr_kty: [u64; MP_N];
var pr_kka: [u64; MP_N];
var pr_kl: [u64; MP_N];
var pr_klim: u64;                  // MP_N * PR_KL * 64
var pr_mfw: u64;                   // MP_N * 32: max fee per gas (a word)
var pr_prw: u64;                   // MP_N * 32: max priority fee per gas
var pr_base: u64;                  // the block's base fee
var pr_tok_ok: u64;                // 1: pr_fee_ok resolved pr_tok
var pr_mark: [u64; MP_N];
var pr_gapc: [u64; MP_N];          // 1: counted in vt_n_build_gap
var pr_feec: [u64; MP_N];          // 1: counted in vt_n_build_fee
var pr_mf: [u64; MP_N];            // max fee per gas (a legacy or 2930 tx's gas price), saturated
var pr_bfc: [u64; MP_N];           // 1: counted in vt_n_build_basefee
var pr_timec: [u64; MP_N];         // 1: counted in vt_n_build_time
var pr_nxt: [u64; MP_N];           // the next entry parked on its lane
var pr_bid: u64;                   // selections made
var pr_out: [u64; MP_N];           // pr_pid when struck while building it
var pr_pid: u64;                   // proposals built
// Pipelined selection (pr_pipe_select): 1 while the entry is in a block
// selected but not confirmed yet; pr_pon 1 while a selection skips those
// entries, each lane's nonce read past its entries in flight.
var pr_fly: [u64; MP_N];
var pr_pon: u64;
// The persistent nonce lanes (pr_link): lane PR_LOOSE holds the entries
// with no nonce lane (expiring nonces, no readable nonce) in arrival order;
// every other lane one sender's account nonce or one (sender, nonce key)
// 2D nonce, its entries sorted by (nonce, arrival). pr_lt maps a lane's key
// (open addressing) to its index + 1; lanes are only added, and when
// PR_LMAX are in use the table is built again from the live entries
// (pr_lcompact). An entry freed in the mempool stays linked until a
// selection passes it or its slot is classified again (pr_unlink).
const PR_LOOSE = 0;
const PR_LMAX = 131073;            // MP_N + 1: every live entry its own lane
const PR_LT = 262144;              // 2 * MP_N
const PR_STEPS = 524288;           // 4 * MP_N: heap steps a selection
var pr_lt: [u64; PR_LT];
var pr_lkey: u64;                  // PR_LMAX * 64: sender (20), kind (at 24), nonce key (at 32)
var pr_lhd: [u64; PR_LMAX];        // first entry (MP_NONE: empty)
var pr_ltl: [u64; PR_LMAX];        // last entry
var pr_lap: [u64; PR_LMAX];        // its index in pr_lact + 1 (0: empty)
var pr_lbid: [u64; PR_LMAX];       // pr_bid it was resolved in
var pr_lst: [u64; PR_LMAX];        // its nonce at the parent (MP_NONE: none, taken as loose)
var pr_lv: [u64; PR_LMAX];         // the next nonce the block takes
var pr_lcur: [u64; PR_LMAX];       // its next entry (the heap's)
var pr_lact: [u64; PR_LMAX];       // the lanes holding entries
var pr_nact: u64;
@capacity(PR_LMAX, drop) var pr_nl: u64;                    // lanes in use
var pr_lhf: u64;                   // the fork + 1 the linked entries were classified under
var pr_eln: [u64; MP_N];           // per entry: its lane + 1 (0: not linked)
var pr_enx: [u64; MP_N];
var pr_epv: [u64; MP_N];
var pr_heap: [u64; PR_LMAX];       // lanes by the arrival of their next entry
var pr_hkey: [u64; PR_LMAX];
var pr_nh: u64;
var vt_n_lanes: u64;               // lanes with entries at the last selection
var vt_n_lane_steps: u64;          // entries a selection visited (all selections)
var pr_acct: [u8; 64];             // 64 scratch (state_account)
var pr_xbuf: u64;                  // MP_MAXTX + 64 scratch
var pr_k: [u8; 32];                // 32 scratch
var pr_v: [u8; 32];                // 32 scratch
var pr_tok: [u8; 32];              // 32 scratch
var pr_w: [u8; 64];                // word scratch
var pr_bw: [u8; 64];               // word scratch
// One selection's limits and sums.
var pr_now: u64;                   // the block's timestamp (s)
var pr_nanc: u64;                  // unfinalized ancestors under the parent (0: the tip)
var pr_shf: Hardfork;                   // its fork
var pr_glim: u64;
var pr_gen: u64;
var pr_budget: u64;
var pr_sum: u64;
var pr_npsum: u64;
var pr_bytes: u64;
// vt_propose_code when no block was built (import codes otherwise):
// the parent is not held, held but its chain to the tip is incomplete
// (pending), invalid, or an ancestor is missing.
enum PrNoBlock {
    NoParent = 201,
    Unverified,
    Invalid,
    NoPath,
}

// The arena blocks pr_init allocates (each global's only assignments are
// nd_alloc of its size, or 0 before pr_init), read through spans: a whole
// block, or one slot's entry of it. Each halts before pr_init.
const PR_S32 = 4194304;             // MP_N * 32
const PR_LKEY = 8388672;            // PR_LMAX * 64
const PR_KLIM = 33554432;           // MP_N * PR_KL * 64
const PR_XBUF = 131136;             // MP_MAXTX + 64
const PR_CCK = 196608;              // PR_CC * PR_CC_W
const PR_CCV = 131072;              // PR_CC * 32
const PR_XS = 16777216;             // MP_N * 128
@span(return, PR_CAP) fn pr_bufm() -> u64 { if pr_buf == 0 { exit(95); } return pr_buf; }
@span(return, PR_XBUF) fn pr_xbufm() -> u64 { if pr_xbuf == 0 { exit(95); } return pr_xbuf; }
@span(return, 32) fn pr_from_at(s: u64) -> u64 { if pr_from == 0 || s >= MP_N { exit(95); } return mem_sl(pr_from, PR_S32, 32 * s, 32); }
@span(return, 32) fn pr_nkey_at(s: u64) -> u64 { if pr_nkey == 0 || s >= MP_N { exit(95); } return mem_sl(pr_nkey, PR_S32, 32 * s, 32); }
@span(return, 32) fn pr_xh_at(s: u64) -> u64 { if pr_xh == 0 || s >= MP_N { exit(95); } return mem_sl(pr_xh, PR_S32, 32 * s, 32); }
@span(return, 32) fn pr_ftok_at(s: u64) -> u64 { if pr_ftok == 0 || s >= MP_N { exit(95); } return mem_sl(pr_ftok, PR_S32, 32 * s, 32); }
@span(return, 32) fn pr_maxw_at(s: u64) -> u64 { if pr_maxw == 0 || s >= MP_N { exit(95); } return mem_sl(pr_maxw, PR_S32, 32 * s, 32); }
@span(return, 32) fn pr_payer_at(s: u64) -> u64 { if pr_payer == 0 || s >= MP_N { exit(95); } return mem_sl(pr_payer, PR_S32, 32 * s, 32); }
@span(return, 32) fn pr_kid_at(s: u64) -> u64 { if pr_kid == 0 || s >= MP_N { exit(95); } return mem_sl(pr_kid, PR_S32, 32 * s, 32); }
@span(return, 32) fn pr_mfw_at(s: u64) -> u64 { if pr_mfw == 0 || s >= MP_N { exit(95); } return mem_sl(pr_mfw, PR_S32, 32 * s, 32); }
@span(return, 32) fn pr_prw_at(s: u64) -> u64 { if pr_prw == 0 || s >= MP_N { exit(95); } return mem_sl(pr_prw, PR_S32, 32 * s, 32); }
@span(return, 64) fn pr_lkey_at(l: u64) -> u64 { if pr_lkey == 0 || l >= PR_LMAX { exit(95); } return mem_sl(pr_lkey, PR_LKEY, 64 * l, 64); }
@span(return, 64) fn pr_klim_at(s: u64, j: u64) -> u64 { if pr_klim == 0 || s >= MP_N || j >= PR_KL { exit(95); } return mem_sl(pr_klim, PR_KLIM, 64 * (s * PR_KL + j), 64); }
@span(return, PR_CC_W) fn pr_cck_at(c: u64) -> u64 { if pr_cck == 0 || c >= PR_CC { exit(95); } return mem_sl(pr_cck, PR_CCK, PR_CC_W * c, PR_CC_W); }
@span(return, 32) fn pr_ccv_at(c: u64) -> u64 { if pr_ccv == 0 || c >= PR_CC { exit(95); } return mem_sl(pr_ccv, PR_CCV, 32 * c, 32); }
@span(return, 128) fn pr_xs_at(s: u64) -> u64 { if pr_xs == 0 || s >= MP_N { exit(95); } return mem_sl(pr_xs, PR_XS, 128 * s, 128); }

// Calls into node/import.tl, @trusted while those functions are not checked.
fn pr_x_sigbatch() -> u64 { let n = imp_sigbatch(); if n > 256 { return 256; } return n; }
@pre(s < VT_N) fn pr_x_begin_block(s: u64) -> u64 { return state_begin_block(vt_num[s], 0); }

var pr_rhx: [u8; 64] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

@once fn pr_init() -> u64 {
    if pr_ready == 1 {
        return 0;
    }
    pr_buf = nd_alloc(PR_CAP);
    pr_from = nd_alloc(PR_S32);
    pr_lkey = nd_alloc(PR_LKEY);
    pr_lhd[PR_LOOSE] = MP_NONE;
    pr_ltl[PR_LOOSE] = MP_NONE;
    pr_nl = 1;
    pr_nkey = nd_alloc(PR_S32);
    pr_xh = nd_alloc(PR_S32);
    pr_xs = nd_alloc(PR_XS);   // node/admok.tl ak_fill: an expiring entry's seen slot and key
    pr_ftok = nd_alloc(PR_S32);
    pr_maxw = nd_alloc(PR_S32);
    pr_payer = nd_alloc(PR_S32);
    pr_kid = nd_alloc(PR_S32);
    pr_klim = nd_alloc(PR_KLIM);
    pr_mfw = nd_alloc(PR_S32);
    pr_prw = nd_alloc(PR_S32);
    pr_xbuf = nd_alloc(PR_XBUF);
    pr_cck = nd_alloc(PR_CCK);
    pr_ccv = nd_alloc(PR_CCV);
    pr_ccgen = 1;
    hd_aa_init();
    mp_init();
    pr_fee_buf();
    let i = 0;
    while i < 32 fuel 32 {
        mem_st8(bufaddr(pr_rh), 32, i, (hex_val(pr_rhx[2 * i]) * 16 + hex_val(pr_rhx[2 * i + 1])) & 255);
        i = i + 1;
    }
    store8(bufaddr(pr_zero), 0x80);
    keccak256(bufaddr(pr_zero), 1, bufaddr(pr_eroot));
    store8(bufaddr(pr_zero), 0xc0);
    keccak256(bufaddr(pr_zero), 1, bufaddr(pr_eomm));
    store8(bufaddr(pr_zero), 0);
    pr_ready = 1;
    return 0;
}

// pr_buf's next k bytes, at pr_p (halts past PR_CAP).
@span(return, k) fn pr_b_at(k: u64) -> u64 {
    let p = pr_p;
    if p > PR_CAP { exit(95); }
    if k > PR_CAP - p { exit(95); }
    return mem_sl(pr_bufm(), PR_CAP, p, k);
}

fn pr_b(x: u64) -> u64 {
    let p = pr_p;
    if p >= PR_CAP || x > 255 { rt_fatal(97); return 0; }
    mem_st8(pr_bufm(), PR_CAP, p, x);
    pr_p = p + 1;
    return 0;
}

// The k big-endian bytes of v (k <= 8).
fn pr_u64_be(v: u64, k: u64) -> u64 {
    if k > 8 { rt_fatal(97); return 0; }
    let j = 0;
    let sh = k;
    while j < k && sh > 0 fuel 8 {
        sh = sh - 1;
        pr_b((v >> (sh * 8)) & 255);
        j = j + 1;
    }
    return 0;
}

// RLP length header with base 0x80 (string) or 0xc0 (list).
@pre(base <= 0xc0) fn pr_hdr(base: u64, n: u64) -> u64 {
    if n < 56 {
        return pr_b(base + n);
    }
    let k = be_len(n);
    if k > 8 { rt_fatal(97); return 0; }
    pr_b(base + 55 + k);
    return pr_u64_be(n, k);
}

fn pr_str(p: u64, n: u64) -> u64 {
    if n == 1 {
        // the byte in its place, which stays when below 0x80
        let d = pr_b_at(1);
        mem_copy(d, p, 1);
        if mem_ld8(d, 1, 0) < 0x80 {
            pr_p = wadd(pr_p, 1);
            return 0;
        }
    }
    pr_hdr(0x80, n);
    mem_copy(pr_b_at(n), p, n);
    pr_p = wadd(pr_p, n);
    return 0;
}

fn pr_u64(v: u64) -> u64 {
    if v == 0 {
        return pr_b(0x80);
    }
    if v < 0x80 {
        return pr_b(v);
    }
    let k = be_len(v);
    if k > 8 { rt_fatal(97); return 0; }
    pr_b(0x80 + k);
    return pr_u64_be(v, k);
}

fn pr_open() -> u64 {
    let sp = pr_sp;
    let p = pr_p;
    if sp >= 16 || p > PR_CAP - 9 { rt_fatal(97); return 0; }
    pr_stk[sp] = p;
    pr_sp = sp + 1;
    pr_p = p + 9;
    return 0;
}

fn pr_close() -> u64 {
    return pr_close_n(0);
}

// pr_close of a list whose payload runs x bytes past what is written: its
// header counts them, and they are written after it without moving
// (pr_block_w's transactions and empty lists).
fn pr_close_n(x: u64) -> u64 {
    let sp = pr_sp;
    if sp == 0 || sp > 16 { rt_fatal(97); return 0; }
    sp = sp - 1;
    pr_sp = sp;
    let s = pr_stk[sp];
    let e = pr_p;
    if e > PR_CAP || e < 9 { rt_fatal(97); return 0; }
    let e9 = e - 9;
    if s > PR_CAP || s > e9 { rt_fatal(97); return 0; }
    let pay = e9 - s;
    pr_p = s;
    pr_hdr(0xc0, wadd(pay, x));
    let q = pr_p;
    if q < s { rt_fatal(97); return 0; }
    let h = q - s;
    if h > 9 { rt_fatal(97); return 0; }
    // h <= 9: a copy to a lower address (mem_copy's forward words)
    let b = pr_bufm();
    mem_copy(mem_sl(b, PR_CAP, s + h, pay), mem_sl(b, PR_CAP, s + 9, pay), pay);
    pr_p = s + h + pay;
    return 0;
}

// The block on the current parent record, its transactions the mempool
// slots in pr_sel, with the given state root, transactions root, receipts
// root, logs bloom and gas used.
// The block's header and body as pr_block writes them, for a transaction
// decoded inside a one-transaction block (pr_classify, rcw_one): never
// executed or sealed, so its beneficiary is whatever vt_fee_recipient holds.
fn pr_block_decode(ts_ms: Millis, view: View, sr32: u64, txr32: u64, rr32: u64, bloom: u64, gas: u64) -> u64 {
    return pr_block_w(ts_ms, view, sr32, txr32, rr32, bloom, gas);
}

// A block executed or sealed: its beneficiary pr_fee_own's (132 otherwise).
@after(pr_fee_own) fn pr_block(ts_ms: Millis, view: View, sr32: u64, txr32: u64, rr32: u64, bloom: u64, gas: u64) -> u64 {
    return pr_block_w(ts_ms, view, sr32, txr32, rr32, bloom, gas);
}

fn pr_block_w(ts_ms: Millis, view: View, sr32: u64, txr32: u64, rr32: u64, bloom: u64, gas: Gas) -> u64 {
    let ts: u64 = ts_ms / 1000;
    let gl = imp_p_gas_limit;
    let f = imp_hf_at(ts);
    let shared = gl / 10;
    if hf_at(f, Hardfork.T4) {
        shared = 0;
    }
    let general = imp_general_gas(f, gl, shared);
    // the block's list is closed after its header item, counting the
    // transactions' list and the empty ones still to come (pr_close_n):
    // only the header item moves down to follow the block's list header;
    // the transactions' list header is written from their summed lengths
    // (pr_item_w), so neither list's bytes move (pr_close's copy of the
    // whole block and of the whole transaction list before)
    pr_p = 0;
    pr_sp = 0;
    pr_open();                      // block
    pr_open();                      // TempoHeader
    pr_u64(general);
    pr_u64(shared);
    pr_u64(ts_ms % 1000);
    pr_open();                      // inner
    pr_str(imp_p_hash, 32);
    pr_str(bufaddr(pr_eomm), 32);
    pr_str(vt_fee_recipient, 20);
    pr_str(sr32, 32);
    pr_str(txr32, 32);              // transactions root
    pr_str(rr32, 32);               // receipts root
    pr_str(bloom, 256);             // logs bloom
    pr_u64(0);                      // difficulty
    pr_u64(wadd(imp_p_number, 1));
    pr_u64(gl);
    pr_u64(gas);                    // gas used
    pr_u64(ts);
    if vt_extra_n > 0 {
        pr_str(vt_extra, vt_extra_n);   // extra data
    } else {
        pr_str(bufaddr(pr_zero), 0);
    }
    pr_str(bufaddr(pr_zero), 32);            // mix hash
    pr_str(bufaddr(pr_zero), 8);             // nonce
    pr_u64(imp_next_base_fee(ts));
    pr_str(bufaddr(pr_eroot), 32);           // withdrawals root
    pr_u64(0);                      // blob gas used
    pr_u64(0);                      // excess blob gas
    pr_str(bufaddr(pr_zero), 32);            // parent beacon block root
    pr_str(bufaddr(pr_rh), 32);              // requests hash
    pr_close();
    // consensus context; from T14 none without a proposer key (a driver
    // without consensus, as a Rust --dev block: node/import.tl
    // imp_benef_check reads a context's proposer)
    if hf_before(f, Hardfork.T14) || hd_iszero(bufaddr(vt_ctx_leader), 32) == 0 {
        pr_open();
        pr_u64(vt_ctx_epoch);
        pr_u64(view);
        pr_u64(vt_ctx_pview);
        pr_str(bufaddr(vt_ctx_leader), 32);
        pr_close();
    }
    pr_close();
    // a selection past PR_MAXTX, or lengths that disagree below, make a
    // block of 0 bytes, which every caller's decode refuses (vt_decode,
    // vt_decode_s)
    let nsel = pr_nsel;
    if nsel > PR_MAXTX { return 0; }
    let tp = 0;                     // the transactions' list payload
    let i = 0;
    while i < nsel fuel PR_MAXTX {
        tp = wadd(tp, pr_item_w(pr_sel[i], 0));
        i = i + 1;
    }
    // the transactions list, then the ommers and withdrawals lists (empty:
    // 0xc0 each), written after the block's close
    let x = wadd(wadd(pr_rlp_hlen(tp), tp), 2);
    pr_close_n(x);                  // block
    let e = wadd(pr_p, x);
    pr_hdr(0xc0, tp);               // transactions: a legacy tx as its RLP
    i = 0;                          // list, a typed one as a string
    while i < nsel fuel PR_MAXTX {
        pr_item_w(pr_sel[i], 1);
        i = i + 1;
    }
    pr_b(0xc0);                     // ommers
    pr_b(0xc0);                     // withdrawals
    // the lengths pr_item_w counted are the bytes it wrote (one function)
    if pr_p != e { return 0; }
    return pr_p;
}

// The bytes of an RLP length header for a payload of n bytes.
@total fn pr_rlp_hlen(n: u64) -> u64 {
    if n < 56 {
        return 1;
    }
    return wadd(be_len(n), 1);
}

// Entry s as a block's list item, its length in bytes: written at pr_p
// when w is 1 (a legacy transaction as its RLP list, a typed one as a
// string), else only counted (pr_block_w's transactions' list header).
fn pr_item_w(s: u64, w: u64) -> Len {
    if s >= MP_N { rt_fatal(97); return 0; }
    let n = mp_len[s];
    let raw = mp_raw_of(s, n);
    if n != 0 && mem_ld8(raw, n, 0) >= 0xc0 {
        if w == 1 {
            mem_copy(pr_b_at(n), raw, n);
            pr_p = wadd(pr_p, n);
        }
        return n;
    }
    if w == 1 {
        pr_str(raw, n);
    }
    if n == 1 && mem_ld8(raw, n, 0) < 0x80 {
        return 1;
    }
    return wadd(pr_rlp_hlen(n), n);
}

// Entry s as a block's list item at pr_p.
fn pr_item(s: u64) -> u64 {
    pr_item_w(s, 1);
    return 0;
}

// The max fee per gas field of a decoded transaction (a legacy or 2930
// one's gas price; handler.tl hd_prices), 2^64 - 1 when wider than 8 bytes.
fn pr_tx_maxfee(t: u64) -> u64 {
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    let pf = 3;
    if ty == TxType.Legacy {
        pf = 1;
    } else if ty == TxType.Eip2930 || ty == TxType.Tempo {
        pf = 2;
    }
    na_span(bufaddr(pr_w), fld(c, pf));
    if w_fits64(bufaddr(pr_w)) == 0 {
        return 18446744073709551615;
    }
    return w_low64(bufaddr(pr_w));
}

// 1 when the field (a nonce key) is 32 bytes of 0xff.
fn pr_is_max(f: u64) -> u64 {
    if pool_l(f) != 32 {
        return 0;
    }
    let p = pool_span(f, 32);
    let i = 0;
    while i < 32 fuel 32 {
        if mem_ld8(p, 32, i) != 0xff {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The fee check of entry s (decoded tx t, its sender recovered) under hf
// (fee_manager.rs resolve_fee_token, handler/config.rs resolve_fee_context):
// max fee into pr_maxw, the fee payer into pr_payer (the sender, or the
// account a 0x76 fee_payer_signature recovers), how the token resolves into
// pr_fk / pr_ftok. Returns 2 when the fee payer signature is invalid or,
// from T2, the sender's own (the tx never imports), else 1. A recovery
// worker's (rcw_cls) is node/enc_bnd.tl eb_fee: the same parts, its calls
// at most EB_NC.
fn pr_fee_class(t: u64, s: u64, hf: Hardfork) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    pr_fee_head(t, s);
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    let snd = pr_from_at(s);
    let pay = pr_payer_at(s);
    let aa = ty == TxType.Tempo;
    if aa && pool_p(fld(c, T_FEE_PAYER)) != 0 {
        if tx_fee_payer_hash(t, snd, bufaddr(pr_k)) != 0 {
            return 1;
        }
        if sh_r == 0 || sh_s == 0 { exit(99); }   // tx_fee_payer_hash ran sh_init, which allocated them
        let e = secp256k1_recover(bufaddr(pr_k), sh_recid, sh_r, sh_s, pay);
        if e == 1 {
            return 1;                // the crypto hook is unavailable: not checked
        }
        if e != 0 {
            return 2;                // InvalidFeePayerSignature
        }
        if hf_at(hf, Hardfork.T2) && mem_eq(pay, snd, 20) == 1 {
            return 2;                // SelfSponsoredFeePayer
        }
    }
    let self_pay = mem_eq(pay, snd, 20);
    if aa && pr_fee_named(t, s) == 1 {
        return 1;
    }
    hd_calls_of(t);
    let same = 0;                    // (only read for a TIP-20 call 0 its sender pays)
    if hd_ncalls != 0 && hd_cto[0] != 0 && imp_is_tip20(hd_cto_at(0)) == 1 && (aa == 0 || self_pay == 1) {
        same = pr_fee_same(hf, hd_cto_at(0));
    }
    return pr_fee_calls(s, hf, aa, self_pay, same);
}

// pr_fee_class's start: entry s's fee check unset, its max fee (gas limit
// pr_g[s] times its max fee per gas) into pr_maxw, its fee payer the sender.
fn pr_fee_head(t: u64, s: u64) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    pr_fk[s] = PrFee.None;
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    let pf = 3;
    if ty == TxType.Legacy {
        pf = 1;
    } else if ty == TxType.Eip2930 || ty == TxType.Tempo {
        pf = 2;
    }
    na_span(bufaddr(pr_w), fld(c, pf));
    hd_spend(pr_maxw_at(s), pr_g[s], bufaddr(pr_w));
    prl_cp20(mem_sl(pr_payer_at(s), 32, 0, 20), mem_sl(pr_from_at(s), 32, 0, 20));
    return 0;
}

// A 0x76 tx t's fee token, when it names one: into pr_ftok (PrFee.Fixed;
// one not of 20 bytes is left unchecked), 1; else 0.
fn pr_fee_named(t: u64, s: u64) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    let ft = fld(pool_v(t), T_FEE_TOKEN);
    if pool_p(ft) == 0 {
        return 0;
    }
    if pool_l(ft) != 20 {
        return 1;
    }
    prl_cp20(mem_sl(pr_ftok_at(s), 32, 0, 20), pool_span(ft, 20));
    pr_fk[s] = PrFee.Fixed;
    return 1;
}

// 1 when call j (hd_calls_of's) is a TIP-20 transfer to the token at to0:
// transfer or transferWithMemo, before T7 also 0x940a4e45; else 0.
@span(to0, 20) @pre(j < 1024) fn pr_fee_same1(hf: Hardfork, to0: u64, j: u64) -> u64 {
    if hd_cto[j] == 0 || prl_eq20(hd_cto_at(j), to0) == 0 {
        return 0;
    }
    let sl = hd_sel(j);
    if sl != 0xa9059cbb && sl != 0x95777d59 {
        if hf_at(hf, Hardfork.T7) || sl != 0x940a4e45 {
            return 0;
        }
    }
    return 1;
}

// 1 when every call (hd_calls_of's) is a transfer to the token at to0.
@span(to0, 20) fn pr_fee_same(hf: Hardfork, to0: u64) -> u64 {
    let j = 0;
    while j < hd_ncalls && j < 1024 fuel 1024 {
        if pr_fee_same1(hf, to0, j) == 0 {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// pr_fee_class's end, after hd_calls_of (same: pr_fee_same's answer when
// call 0 has a to): how entry s's token resolves from its calls. 1.
fn pr_fee_calls(s: u64, hf: u64, aa: u64, self_pay: u64, same: u64) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    if hd_ncalls == 0 || hd_cto[0] == 0 {
        if hd_ncalls != 0 {
            pr_fk[s] = PrFee.Fall;    // a create first
        }
        return 1;
    }
    let tk = mem_sl(pr_ftok_at(s), 32, 0, 20);
    let to0 = hd_cto_at(0);
    // setUserToken(token) to the fee manager (not 0x76, the sender pays):
    // the token it sets, read from the calldata (alloy's abi_decode: the
    // low 20 bytes of the word, trailing bytes allowed)
    if aa == 0 && prl_eq20(to0, mem_sl(hd_afm(), 32, 0, 20)) == 1 && hd_clen[0] >= 36 && hd_sel(0) == 0xe7897444 {
        prl_cp20(tk, mem_sl(hd_cdata_at(0, 36), 36, 16, 20));
        pr_fk[s] = PrFee.Fixed;
        return 1;
    }
    // TIP-20 transfers to one token name it (a 0x76 tx's only when its
    // sender pays)
    if same == 1 && imp_is_tip20(to0) == 1 && (aa == 0 || self_pay == 1) {
        prl_cp20(tk, to0);
        pr_fk[s] = PrFee.Infer;
        return 1;
    }
    // swapExactAmountIn / swapExactAmountOut(tokenIn, tokenOut, uint128,
    // uint128) on the DEX (a 0x76 tx's only call): tokenIn
    if prl_eq20(to0, mem_sl(hd_adex(), 32, 0, 20)) == 1 && (aa == 0 || hd_ncalls == 1) && hd_clen[0] >= 132 {
        let sw = hd_sel(0);
        if sw == 0xf8856c0f || sw == 0xf0122b75 {
            prl_cp20(tk, mem_sl(hd_cdata_at(0, 36), 36, 16, 20));
            pr_fk[s] = PrFee.Dex;
            return 1;
        }
    }
    pr_fk[s] = PrFee.Fall;
    return 1;
}

// The access key check of keychain-signed entry s (decoded 0x76 tx t, key
// pr_kid, signature type ot): a key the tx authorizes itself is checked
// against the authorization's limits (prepare_keychain's same-tx path),
// any other against its stored row.
fn pr_key_class(t: u64, s: u64, ot: u64) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    let c = pool_v(t);
    pr_kc[s] = PrKey.Key;
    pr_kty[s] = ot;
    pr_kka[s] = 0;
    pr_kl[s] = 0;
    na_span(pr_mfw_at(s), fld(c, 2));
    na_span(pr_prw_at(s), fld(c, 1));
    let ka = fld(c, T_KEYAUTH);
    if pool_p(ka) == 0 {
        return 0;
    }
    pr_kka[s] = 1;
    let a = fld(ka, 0);
    let kf = fld(a, 2);
    if pool_l(kf) != 20 || mem_eq(pool_span(kf, 20), pr_kid_at(s), 20) == 0 {
        return 0;
    }
    // same-tx authorization: its limits (none: unlimited)
    pr_kc[s] = PrKey.None;
    let lim = hd_ka_optf(a, 4);
    let nl = 0;
    if lim != 0 { nl = pool_l(lim); }
    if lim == 0 || nl > PR_KL {
        return 0;
    }
    let j = 0;
    while j < nl fuel PR_KL {
        let it = fld(lim, j);
        let o = pr_klim_at(s, j);
        let tf = fld(it, 0);
        let lf = fld(it, 1);
        if pool_l(tf) != 20 || pool_l(lf) > 32 {
            return 0;
        }
        mem_copy(o, pool_o(tf), 20);
        na_span(mem_sl(o, 64, 32, 32), lf);
        j = j + 1;
    }
    pr_kl[s] = nl;
    pr_kc[s] = PrKey.Inline;
    return 0;
}

// Decodes mempool entry s alone (a block holding only it) and classifies
// it under fork hf: 1 usable, 0 refused (and dropped).
// Entry s's validity window (a 0x76 tx's) and nonce check from decoded tx
// t under hf (pr_classify's, and a recovery worker's in slot 0): the nonce,
// the check, and for an expiring nonce the replay hash at pr_xh (handler.tl
// hd_aa: from T1B keccak(signing payload || sender snd), before it the tx
// hash h32), for a 2D one the nonce key at pr_nkey.
@ensures(result == 0)
@grant(decode) fn pr_cls_nonce(t: u64, s: u64, hf: Hardfork, snd: u64, h32: u64) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    if pr_cls_nhead(t, s, hf, h32) == 1 {
        if tx_sigenc(t) != 0 || wp + 20 > MP_MAXTX + 64 {
            pr_nchk[s] = PrNonce.None;
        } else {
            let n = wp;
            let x = pr_xbufm();
            mem_copy(x, wb, n);
            mem_copy(mem_sl(x, PR_XBUF, n, 20), snd, 20);
            keccak256(x, n + 20, pr_xh_at(s));
        }
    }
    return 0;
}

// pr_cls_nonce's work but an expiring nonce's replay hash from T1B: 1 when
// that hash is left to do (pr_nchk[s] is PrNonce.Exp), else 0. A recovery
// worker's (rcw_cls) is node/enc_bnd.tl eb_nonce: this, and that hash from
// the bytes the transaction came as.
fn pr_cls_nhead(t: u64, s: u64, hf: Hardfork, h32: u64) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    pr_va[s] = 0;
    pr_vb[s] = 0;
    pr_non[s] = 0;
    pr_nchk[s] = PrNonce.None;
    let nf = 1;
    if ty == TxType.Legacy {
        nf = 0;
    } else if ty == TxType.Tempo {
        nf = 7;
        let fb = fld(c, 8);
        let fa = fld(c, 9);
        if pool_l(fb) <= 8 { pr_vb[s] = pool_v(fb); }
        if pool_l(fa) <= 8 { pr_va[s] = pool_v(fa); }
    }
    let f = fld(c, nf);
    if pool_l(f) > 8 { return 0; }
    pr_non[s] = pool_v(f);
    pr_nchk[s] = PrNonce.Acct;
    if ty != TxType.Tempo { return 0; }
    let nk = fld(c, T_NONCE_KEY);
    let nl = pool_l(nk);
    if nl > 32 {
        pr_nchk[s] = PrNonce.None;
    } else if nl != 0 && pr_is_max(nk) == 1 && hf_at(hf, Hardfork.T1) {
        pr_nchk[s] = PrNonce.Exp;
        if hf_at(hf, Hardfork.T1B) {
            return 1;
        }
        w_copy(pr_xh_at(s), h32);
    } else if nl != 0 {
        pr_nchk[s] = PrNonce.TwoD;
        let kp = pr_nkey_at(s);
        w_zero(kp);
        eb_cp32(mem_sl(kp, 32, 32 - nl, nl), pool_span(nk, nl), nl);
    }
    return 0;
}

@ensures(result <= 1 && pr_dqn <= 256)
@grant(decode) fn pr_classify(s: u64, ts: Millis, view: View, hf: Hardfork) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    let hf1 = wadd(hf, 1);
    if mp_st[s] == MpState.Ok && pr_hf[s] == hf1 {
        return 1;
    }
    pr_unlink(s);
    if rcw_state(s) == 1 && ak_admit(s, hf) == 1 {
        sc_put(mp_hash_of(s), wadd(pr_from, s * 32), 0, 0, wadd(pr_kid, s * 32));   // its sender cached (ak_fill copies no more)
        return rcw_take_cls(s, hf);
    }
    // inside a one-transaction block (pr_block), as before 45b7866f: decoded alone
    // (voter.tl vt_decode_tx), proposals' gas used left Rust's (tests/node/val_rpc)
    let keep = pr_sel[0]; let keepn = pr_nsel;
    pr_sel[0] = s; pr_nsel = 1;
    let len = pr_block_decode(ts, view, bufaddr(pr_zero), bufaddr(pr_eroot), bufaddr(pr_eroot), bufaddr(pr_zero), 0);
    pr_nsel = keepn; pr_sel[0] = keep;
    if vt_decode_s(pr_bufm(), len, 0) != 0 || pool_l(fld(0, B_TXS)) != 1 { mp_reject(s); return 0; }
    let t = pool_v(fld(0, B_TXS));
    // canonical: the mempool hash is the hash of the block's encoding
    enc_init();
    enc_tx_2718(t);
    let n = mp_len[s];
    if wp != n || n > ENC_CAP || mem_eq(enc_at(0, n), mp_raw_of(s, n), n) == 0 || imp_is_system(t) == 1 {
        mp_reject(s);
        return 0;
    }
    if tx_sbn(t) == 1 {
        mp_reject(s);
        return 0;
    }
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    pr_g[s] = imp_tx_gaslim(t);
    pr_mf[s] = pr_tx_maxfee(t);
    pr_bfc[s] = 0;
    pr_pay[s] = imp_is_payment(t, hf);
    pr_hf[s] = hf1;
    pr_hs[s] = 0;
    pr_nchk[s] = PrNonce.None;
    pr_fk[s] = PrFee.None;
    pr_kc[s] = PrKey.None;
    pr_va[s] = 0;
    pr_vb[s] = 0;
    pr_gapc[s] = 0;
    pr_feec[s] = 0;
    pr_timec[s] = 0;
    // the sender: a worker's (rcw_worker ran recover_sender on the same
    // bytes), else the sender cache's (mempool.tl sc_get), else recovered
    // here; in a classification pass (pr_dfr_on) a plain secp256k1 one
    // whose sender nothing below reads before pr_link is queued for the
    // pass's batch (pr_dresolve) instead
    let rs = 0;
    let wk = rcw_state(s) == 1;
    let sch = 0;
    let dq = 0;
    if wk {
        let jw = rcw_job(rcw_rp);    // rcw_res
        rs = mem_ld64(jw, RCW_W, 3);
        mem_copy(pr_from_at(s), mem_sl(jw, RCW_SZ, 32, 20), 20);
        vt_n_rcw_hit = wadd(vt_n_rcw_hit, 1);
    } else {
        sch = sc_get(mp_hash_of(s));
        if sch != 0 {
            rs = IfRes.Ok;
            mem_copy(pr_from_at(s), vtx_sc_from(sch), 20);
        } else {
            let dfr = 0;
            if pr_dfr_on == 1 && srq_full() == 0 && pr_dqn < 256 {
                dfr = 1;
                if ty == TxType.Tempo {
                    let nk = fld(c, T_NONCE_KEY);
                    let nl = pool_l(nk);
                    if pool_p(fld(c, T_FEE_PAYER)) != 0 || nl > 32 || (nl != 0 && pr_is_max(nk) == 1) {
                        dfr = 0;
                    }
                }
            }
            let pos = srq_n;
            if dfr == 1 {
                pos = srq_arm(pr_from_at(s));
            }
            rs = recover_sender(t, pr_from_at(s));
            srq_disarm();
            if dfr == 1 && srq_n > pos {
                dq = wadd(pos, 1);
            }
        }
    }
    rcw_jp[s] = 0;
    if rs != IfRes.Ok && rs != IfRes.Unavailable {
        mp_reject(s);                // no valid signature: never imports
        return 0;
    }
    if rs == IfRes.Ok {
        pr_hs[s] = 1;
        // a keychain signature: its access key (recover_sender left it in
        // sh_buf + 64) and its inner signature type
        let kc = 0;
        let ot = 0;
        if wk {
            let jk = rcw_job(rcw_rp);
            if mem_ld8(jk, RCW_SZ, 56) == 1 {
                mem_copy(pr_kid_at(s), mem_sl(jk, RCW_SZ, 64, 20), 20);
                kc = 1;
                ot = mem_ld8(jk, RCW_SZ, 57);
            }
        } else if sch != 0 {
            // sch is sc_get's entry: sc_slot of the same hash
            let e = sc_slot(mp_hash_of(s));
            if mem_ld8(e, SC_SZ, 52) == 1 {
                mem_copy(pr_kid_at(s), mem_sl(e, SC_SZ, 56, 20), 20);
                kc = 1;
                ot = mem_ld8(e, SC_SZ, 53);
            }
        } else if ty == TxType.Tempo && sg_user != 0 {
            mem_copy(pr_kid_at(s), sh_buf + 64, 20);
            kc = 1;
            ot = sg_prim;
        }
        if sch == 0 && dq == 0 {
            sc_put(mp_hash_of(s), pr_from_at(s), kc, ot, pr_kid_at(s));
        }
        if kc == 1 && ot == SigType.Config {
            ot = 3;
        }
        pr_cls_nonce(t, s, hf, pr_from_at(s), mp_hash_of(s));
        if pr_fee_class(t, s, hf) == 2 {
            mp_reject(s);            // no valid fee payer: never imports
            return 0;
        }
        if kc == 1 {
            pr_key_class(t, s, ot);
        }
    }
    let q = pr_dqn;
    if dq != 0 && q < 256 {
        // the sender comes with the pass's batch (pr_dresolve)
        pr_dq_s[q] = s;
        pr_dq_p[q] = dq - 1;
        pr_dqn = q + 1;
        return 1;
    }
    mp_st[s] = MpState.Ok;
    if pr_lhf == hf1 {
        pr_link(s);
    }
    return 1;
}

// The entries a classification pass queued (pr_classify with pr_dfr_on):
// their senders recovered in one batch (crypto/hooks.tl srq_flush), then
// each taken as pr_classify takes one, in the order they were classified.
var pr_dfr_on: u64;
var pr_dq_s: [u64; 256];
var pr_dq_p: [u64; 256];
@capacity(256, drop) var pr_dqn: u64;
var vt_n_dfr: u64;                 // senders recovered in such batches

fn pr_dresolve(hf: Hardfork) -> u64 {
    if pr_dqn == 0 {
        return 0;
    }
    srq_flush();
    let i = 0;
    let n = pr_dqn;
    if n > 256 { rt_fatal(97); return 0; }
    while i < n fuel 256 {
        let s = pr_dq_s[i];
        let qp = pr_dq_p[i];
        if s >= MP_N || qp >= 256 { rt_fatal(97); return 0; }
        if srq_rc[qp] != IfRes.Ok {
            mp_reject(s);
        } else {
            // pr_fee_class took the sender as the fee payer before it was
            // in (a queued entry has no fee payer signature)
            mem_copy(pr_payer_at(s), pr_from_at(s), 20);
            sc_put(mp_hash_of(s), pr_from_at(s), 0, 0, pr_kid_at(s));
            mp_st[s] = MpState.Ok;
            if pr_lhf == hf_num(hf) + 1 {
                pr_link(s);
            }
        }
        i = i + 1;
    }
    vt_n_dfr = wadd(vt_n_dfr, n);
    pr_dqn = 0;
    return 0;
}

// The lane key of entry s at k (64 bytes).
@pre(s < MP_N) fn pr_lk_put(k: u64, s: u64) -> u64 {
    hd_zero(k, 64);
    mem_copy(k, pr_from_at(s), 20);
    store64(k + 24, pr_nchk[s]);
    if pr_nchk[s] == PrNonce.TwoD {
        mem_copy(k + 32, pr_nkey_at(s), 32);
    }
    return 0;
}

// Entry s's nonce lane (added when new), or MP_NONE when PR_LMAX lanes are
// in use.
fn pr_lfind(s: u64) -> u64 {
    if s >= MP_N { rt_fatal(99); return MP_NONE; }
    let a = pr_from_at(s);
    let kd = PrNonce(pr_nchk[s]);
    let kp = pr_nkey_at(s);
    let x = load64(a) ^ load64(a + 8) ^ load8(a + 19) ^ kd;
    if kd == PrNonce.TwoD {
        x = x ^ load64(kp) ^ load64(kp + 8) ^ load64(kp + 16) ^ load64(kp + 24);
    }
    let h = x % PR_LT;
    let c = 0;
    while c < PR_LT && pr_lt[h] != 0 fuel PR_LT {
        c = c + 1;
        let l = wsub(pr_lt[h], 1);
        let k = pr_lkey_at(l);
        if load64(k + 24) == kd && mem_eq(k, a, 20) == 1 && (kd != PrNonce.TwoD || mem_eq(k + 32, kp, 32) == 1) {
            return l;
        }
        h = (h + 1) % PR_LT;
    }
    if c == PR_LT && pr_lt[h] != 0 { rt_fatal(97); return MP_NONE; }   // where the old probe ran out of fuel
    if pr_nl >= PR_LMAX {
        return MP_NONE;
    }
    let l = pr_nl;
    pr_nl = pr_nl + 1;
    pr_lt[h] = l + 1;
    pr_lk_put(pr_lkey_at(l), s);
    pr_lhd[l] = MP_NONE;
    pr_ltl[l] = MP_NONE;
    pr_lap[l] = 0;
    pr_lbid[l] = 0;
    return l;
}

// Entry s's ring position (its arrival order among the live entries).
@total fn pr_seq(s: u64) -> u64 {
    return wadd(mp_head, wsub(s, mp_head) & (MP_N - 1));
}

// Takes entry s off its lane (none: nothing); a lane left empty leaves
// pr_lact. (Lane links are slots or MP_NONE, so ">= MP_N" reads MP_NONE.)
fn pr_unlink(s: u64) -> u64 {
    if s >= MP_N { rt_fatal(99); return 0; }
    let e = pr_eln[s];
    if e == 0 {
        return 0;
    }
    if e > PR_LMAX { rt_fatal(99); return 0; }   // a lane + 1
    let l = e - 1;
    pr_eln[s] = 0;
    let p = pr_epv[s];
    let n = pr_enx[s];
    if p >= MP_N {
        pr_lhd[l] = n;
    } else {
        pr_enx[p] = n;
    }
    if n >= MP_N {
        pr_ltl[l] = p;
    } else {
        pr_epv[n] = p;
    }
    let a = pr_lap[l];
    if pr_lhd[l] == MP_NONE && a != 0 {
        let na = pr_nact;
        if a > PR_LMAX || na == 0 || na > PR_LMAX { rt_fatal(99); return 0; }
        let m = pr_lact[na - 1];
        if m >= PR_LMAX { rt_fatal(99); return 0; }
        pr_lact[a - 1] = m;
        pr_lap[m] = a;
        pr_nact = na - 1;
        pr_lap[l] = 0;
    }
    return 0;
}

// 1 when entry a goes before entry b on lane l: nonce, then arrival (the
// loose lane: arrival). vt_n_lwalk counts the calls (pr_link_to's steps).
var vt_n_lwalk: u64;
fn pr_before(l: u64, a: u64, b: LnLive) -> u64 {
    if b == MP_NONE { return 1; }                 // unlinked by pr_keep: walk past it
    if a >= MP_N || b >= MP_N { rt_fatal(99); return 0; }
    vt_n_lwalk = wadd(vt_n_lwalk, 1);
    if l != PR_LOOSE && pr_non[a] != pr_non[b] {
        return pr_non[a] < pr_non[b];
    }
    return pr_seq(a) < pr_seq(b);
}

// Entry p as a lane entry an order may be read of (LnLive): p when it is
// live and classified for this selection; a dead one is unlinked here and
// gives MP_NONE (its pr_epv still names the entry before it), which
// pr_before walks past. A dead entry's pr_seq reads as the latest arrival,
// so comparing it where it was met made every later arrival walk the same
// dead tail again (bugrev/lane_dead_tail: 115 for an order read of a plain
// entry).
unit LnLive = pr_keep;
fn pr_keep(p: u64) -> LnLive {
    if pr_live(p) == 0 { pr_unlink(p); return MP_NONE; }
    return p;
}

// Arrivals come mostly in order, so entry s goes on from the lane's end.
// A dead entry met on the way (included or dropped: it stays linked until
// a selection passes it) is unlinked, as pr_lnext does (pr_unlink returns
// 0; its pr_epv still names the entry before it): once the ring's head
// passed its slot it reads as the latest arrival (pr_seq), so on the loose
// lane (every expiring-nonce entry) a block that took the whole lane left
// a dead tail that each later arrival walked in full, to its place at the
// head: a third of an offline build of expiring-nonce transfers
// (tests/node/build_bench's expiring scenario, tests/bugrev/lane_dead_tail).
fn pr_link_to(l: u64, s: u64) -> u64 {
    if l >= PR_LMAX || s >= MP_N { rt_fatal(99); return 0; }
    pr_eln[s] = l + 1;
    let p = pr_ltl[l];
    let c = 0;
    while c < MP_N && p < MP_N && pr_before(l, s, pr_keep(p)) == 1 fuel MP_N {
        c = c + 1;
        p = pr_epv[p];
    }
    if c == MP_N && p < MP_N { rt_fatal(97); return 0; }   // where the old walk ran out of fuel
    pr_epv[s] = p;
    if p >= MP_N {
        pr_enx[s] = pr_lhd[l];
        pr_lhd[l] = s;
    } else {
        pr_enx[s] = pr_enx[p];
        pr_enx[p] = s;
    }
    let x = pr_enx[s];
    if x >= MP_N {
        pr_ltl[l] = s;
    } else {
        pr_epv[x] = s;
    }
    if pr_lap[l] == 0 {
        let na = pr_nact;
        if na >= PR_LMAX { rt_fatal(99); return 0; }
        pr_lact[na] = l;
        pr_nact = na + 1;
        pr_lap[l] = na + 1;
    }
    return 0;
}

@pre(s < MP_N) fn pr_lane_of(s: u64) -> u64 {
    if pr_nchk[s] == PrNonce.Acct || pr_nchk[s] == PrNonce.TwoD {
        return pr_lfind(s);
    }
    return PR_LOOSE;
}

// Empties every lane (the entries stay classified).
@total fn pr_lclear() -> u64 {
    let i = 0;
    while i < PR_LT fuel PR_LT {
        pr_lt[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < MP_N fuel MP_N {
        pr_eln[i] = 0;
        i = i + 1;
    }
    pr_nl = 1;
    pr_lhd[PR_LOOSE] = MP_NONE;
    pr_ltl[PR_LOOSE] = MP_NONE;
    pr_lap[PR_LOOSE] = 0;
    pr_lbid[PR_LOOSE] = 0;
    pr_nact = 0;
    return 0;
}

// The lanes again from the live entries (lanes are never removed one by
// one): every entry classified under pr_lhf, in ring order.
var vt_n_lane_compact: u64;
fn pr_lcompact() -> u64 {
    vt_n_lane_compact = wadd(vt_n_lane_compact, 1);
    pr_lclear();
    let q = mp_head;
    let c = 0;
    while c < MP_N && q < mp_tail fuel MP_N {
        let s = mp_slot(q);
        if mp_st[s] == MpState.Ok && pr_hf[s] == pr_lhf {
            pr_link_to(pr_lane_of(s), s);
        }
        q = q + 1;
        c = c + 1;
    }
    if c == MP_N && q < mp_tail { rt_fatal(97); }   // where the old loop ran out of fuel
    return 0;
}

// Entries classified under another fork: no lanes, and every live entry is
// classified again (pr_select, pr_preclassify) under hf.
@total fn pr_lreset(hf: u64) -> u64 {
    pr_lclear();
    pr_lhf = wadd(hf, 1);
    pr_pcq = mp_head;
    return 0;
}

// Links classified entry s on its lane.
fn pr_link(s: u64) -> u64 {
    if s >= MP_N { rt_fatal(99); return 0; }
    if pr_eln[s] != 0 {
        return 0;
    }
    let l = pr_lane_of(s);
    if l == MP_NONE {
        pr_lcompact();               // links s too
        return 0;
    }
    pr_link_to(l, s);
    return 0;
}

// 1 when entry s is live and classified for this selection.
@total fn pr_live(s: u64) -> u64 {
    if s >= MP_N {
        return 0;
    }
    return mp_st[s] == MpState.Ok && pr_hf[s] == pr_lhf;
}

// The first live entry of lane l from entry p on (dead ones unlinked).
fn pr_lnext(p: u64) -> u64 {
    let c = 0;
    while c < MP_N && p < MP_N && pr_live(p) == 0 fuel MP_N {
        let n = pr_enx[p];
        pr_unlink(p);
        p = n;
        c = c + 1;
    }
    if c == MP_N && p < MP_N && pr_live(p) == 0 { rt_fatal(97); }   // where the old walk ran out of fuel
    return p;
}

fn pr_hless(i: u64, j: u64) -> u64 {
    if i >= PR_LMAX || j >= PR_LMAX { rt_fatal(99); return 0; }
    let a = pr_heap[i];
    let b = pr_heap[j];
    if a >= PR_LMAX || b >= PR_LMAX { rt_fatal(99); return 0; }
    return pr_hkey[a] < pr_hkey[b];
}

fn pr_hswap(i: u64, j: u64) -> u64 {
    if i >= PR_LMAX || j >= PR_LMAX { rt_fatal(99); return 0; }
    let t = pr_heap[i];
    pr_heap[i] = pr_heap[j];
    pr_heap[j] = t;
    return 0;
}

// Lane l onto the heap at its next entry s.
fn pr_hpush(l: u64, s: u64) -> u64 {
    return pr_hpush_k(l, s, pr_seq(s));
}

// The earliest arrival among the live entries of a lane from its entry p
// on: a lower bound on the arrival of its entry at its nonce, so a lane on
// the heap unresolved (pr_select) reaches the top, is resolved and goes
// back at that entry no later than it would have come out resolved, and
// the merge takes entries in the order resolving every lane first gives.
fn pr_lmin(p: u64, l: u64) -> u64 {
    if p >= MP_N { rt_fatal(99); return 0; }
    let m = pr_seq(p); if prl_short(l) == 1 { return m; }   // in arrival order: node/pr_lane.tl
    let q = pr_enx[p];
    let c = 0;
    while c < MP_N && q < MP_N fuel MP_N {
        if pr_live(q) == 1 && pr_seq(q) < m {
            m = pr_seq(q);
        }
        q = pr_enx[q];
        c = c + 1;
    }
    if c == MP_N && q < MP_N { rt_fatal(97); }   // where the old walk ran out of fuel
    return prl_walked(l, p, m);
}

// Lane l onto the heap at entry s, keyed k.
fn pr_hpush_k(l: u64, s: u64, k: u64) -> u64 {
    let i = pr_nh;
    if l >= PR_LMAX || i >= PR_LMAX { rt_fatal(99); return 0; }
    pr_lcur[l] = s;
    pr_hkey[l] = k;
    pr_heap[i] = l;
    pr_nh = i + 1;
    let c = 0;
    while c < 64 && i > 0 fuel 64 {   // i < PR_LMAX: 18 halvings at most
        c = c + 1;
        let p = (i - 1) / 2;
        if pr_hless(i, p) == 0 {
            return 0;
        }
        pr_hswap(i, p);
        i = p;
    }
    return 0;
}

fn pr_hpop() -> u64 {
    let n = pr_nh;
    if n == 0 || n > PR_LMAX { rt_fatal(99); return 0; }   // where the old decrement trapped
    let l = pr_heap[0];
    n = n - 1;
    pr_nh = n;
    pr_heap[0] = pr_heap[n];
    let i = 0;
    let k = 0;
    while k < 64 && i < PR_LMAX && 2 * i + 1 < n fuel 64 {   // i < n: 18 doublings at most
        k = k + 1;
        let c = 2 * i + 1;
        if c + 1 < n && pr_hless(c + 1, c) == 1 {
            c = c + 1;
        }
        if pr_hless(c, i) == 0 {
            return l;
        }
        pr_hswap(i, c);
        i = c;
    }
    return l;
}

// Counts entry s parked ahead of its lane's next nonce (once).
@total fn pr_gap(s: u64) -> u64 {
    if s < MP_N && pr_gapc[s] == 0 {
        pr_gapc[s] = 1;
        vt_n_build_gap = wadd(vt_n_build_gap, 1);
    }
    return 0;
}

// Lane l stops at a missing nonce before entry s: s and the entries after
// it are parked (counted from the lane's end back to the first counted one:
// arrivals join at the end).
fn pr_gap_lane(l: u64, s: u64) -> u64 {
    if l >= PR_LMAX { rt_fatal(99); return 0; }
    let p = pr_ltl[l];
    let c = 0;
    while c < MP_N && p < MP_N && p != s && pr_gapc[p] == 0 fuel MP_N {
        if pr_live(p) == 1 {
            pr_gap(p);
        }
        p = pr_epv[p];
        c = c + 1;
    }
    if c == MP_N && p < MP_N && p != s && pr_gapc[p] == 0 { rt_fatal(97); }   // where the old walk ran out of fuel
    return pr_gap(s);
}

// Lane l reached the heap's top the first time this selection: its nonce at
// the parent (as tempo's pool reads it), the used entries below it skipped
// (dropped when the parent is the finalized tip; an unfinalized ancestor's
// block may be nullified, and then the entry is needed again), and back on
// the heap at its entry at that nonce.
// Its time goes to PR_G_LRES sampled: every PR_LRES_EVERY-th lane is
// timed and counts for that many (two clock_gettime syscalls a lane were
// a quarter of the stage's time on the builder bench).
const PR_LRES_EVERY = 16;
fn pr_lresolve(l: u64) -> u64 {
    let n = pr_stg[PR_G_LANES];
    pr_stg[PR_G_LANES] = wadd(n, 1);
    if n % PR_LRES_EVERY != 0 {
        pr_lres(l);
        return 0;
    }
    let t = imp_now_us();
    pr_lres(l);
    pr_stg[PR_G_LRES] = wadd(pr_stg[PR_G_LRES], wmul(wsub(imp_now_us(), t), PR_LRES_EVERY));
    return 0;
}

// NonceManager's address (hd_aa_init's 32-byte block, its only assignment).
@span(return, 32) fn pr_anon() -> u64 { if hd_a_nonce == 0 { exit(95); } return hd_a_nonce; }

fn pr_lres(l: u64) -> u64 {
    if l >= PR_LMAX { rt_fatal(99); return 0; }
    pr_lbid[l] = pr_bid;
    pr_lst[l] = MP_NONE;
    let p = pr_lnext(pr_lhd[l]);
    if p >= MP_N {
        return 0;
    }
    if l != PR_LOOSE {
        let k = pr_lkey_at(l);
        let kd = PrNonce(load64(k + 24));
        if kd == PrNonce.Acct {
            @ignore("an unreadable nonce leaves pr_lst at MP_NONE, handled below") if tp_if_account(k, bufaddr(pr_acct), mem_sl(bufaddr(pr_acct), 64, 32, 32)) == IfRes.Ok {
                pr_lst[l] = if_nonce;
            }
        } else {
            hd_nonce_slot(bufaddr(pr_k), k, k + 32);
            @ignore("an unreadable nonce leaves pr_lst at MP_NONE, handled below") if tp_if_sload(pr_anon(), bufaddr(pr_k), bufaddr(pr_v)) == IfRes.Ok && hd_iszero(bufaddr(pr_v), 24) == 1 {
                pr_lst[l] = hd_be64(bufaddr(pr_v));
            }
        }
    }
    let st = pr_lst[l];
    if st == MP_NONE {
        pr_hpush(l, p);
        return 0;
    }
    pr_lv[l] = st;
    // a pipelined selection: the lane's entries in flight take its nonces
    if pr_pon == 1 {
        let f = p;
        let c = 0;
        while c < MP_N && f < MP_N && pr_non[f] <= st fuel MP_N {
            if pr_non[f] == st && pr_fly[f] == 1 {
                st = wadd(st, 1);
            }
            f = pr_lnext(pr_enx[f]);
            c = c + 1;
        }
        if c == MP_N && f < MP_N && pr_non[f] <= st { rt_fatal(97); }   // where the old walk ran out of fuel
        pr_lv[l] = st;
    }
    let m = 0;
    while m < MP_N && p < MP_N && pr_non[p] < st fuel MP_N {
        let n = pr_lnext(pr_enx[p]);
        if pr_out[p] != pr_pid && pr_fly[p] == 0 {
            vt_n_build_stale = wadd(vt_n_build_stale, 1);
            if pr_nanc == 0 {
                pr_unlink(p);
                mp_drop(p);
            }
        }
        p = n;
        m = m + 1;
    }
    if m == MP_N && p < MP_N && pr_non[p] < st { rt_fatal(97); }   // where the old walk ran out of fuel
    if p >= MP_N {
        return 0;
    }
    if pr_non[p] > st {
        pr_gap_lane(l, p);
        return 0;
    }
    pr_hpush(l, p);
    return 0;
}

// Lane l's next entry s is at the heap's top: tried, and the lane back on
// the heap at the entry that follows (the next nonce once s is taken,
// another at s's nonce when it is not; the loose lane and a lane with no
// readable nonce: the next entry either way).
fn pr_lstep(l: u64, s: u64) -> u64 {
    if l >= PR_LMAX || s >= MP_N { rt_fatal(99); return 0; }
    vt_n_lane_steps = wadd(vt_n_lane_steps, 1);
    let ok = 0;
    if pr_out[s] != pr_pid && pr_mark[s] != pr_bid && pr_fly[s] == 0 {
        ok = pr_try(s);
    }
    let n = pr_enx[s];
    if pr_live(s) == 0 {
        pr_unlink(s);
    }
    n = pr_lnext(n);
    if l == PR_LOOSE || pr_lst[l] == MP_NONE {
        if n < MP_N {
            pr_hpush(l, n);
        }
        return ok;
    }
    let v = pr_non[s];
    if ok == 1 {
        pr_lv[l] = wadd(v, 1);
        let c = 0;
        while c < MP_N && n < MP_N && pr_non[n] == v fuel MP_N {
            n = pr_lnext(pr_enx[n]);  // the same nonce again: taken already
            c = c + 1;
        }
        if c == MP_N && n < MP_N && pr_non[n] == v { rt_fatal(97); }   // where the old walk ran out of fuel
        if n >= MP_N {
            return ok;
        }
        if pr_non[n] == wadd(v, 1) {
            // one that arrived before s waited (parked) for it
            if pr_seq(n) < pr_seq(s) {
                pr_gap(n);
            }
            pr_hpush(l, n);
        } else {
            pr_gap_lane(l, n);
        }
        return ok;
    }
    if n < MP_N && pr_non[n] == v {
        pr_hpush(l, n);
    }
    return ok;
}

// 1 when holder20's balance of TIP-20 tok20 at the parent covers word w.
fn pr_covers(tok20: u64, holder20: u64, w: u64) -> u64 {
    if hd_is_tip20(tok20) == 0 {
        return 1;                    // not a TIP-20: execution decides
    }
    // the parent's state does not change within a selection: each
    // (token, holder) balance is read once (pr_cc_find)
    let c = pr_cc_find(tok20, holder20);
    if load64(pr_cck_at(c) + 40) != pr_ccgen {
        prl_slot(bufaddr(pr_k), holder20);    // node/pr_lane.tl: the worker's slot
        if tp_if_sload(tok20, bufaddr(pr_k), bufaddr(pr_v)) != IfRes.Ok {
            return 1;
        }
        mem_copy(pr_cck_at(c), tok20, 20);
        mem_copy(pr_cck_at(c) + 20, holder20, 20);
        store64(pr_cck_at(c) + 40, pr_ccgen);
        mem_copy(pr_ccv_at(c), bufaddr(pr_v), 32);
    } else {
        vt_n_sel_cc = wadd(vt_n_sel_cc, 1);
    }
    w_from_be(bufaddr(pr_bw), pr_ccv_at(c), 0, 32);
    return w_lt(bufaddr(pr_bw), w) == 0;
}

// The balance cache's slot for (tok20, holder20): the entry holding that
// pair when it is of this selection (pr_ccgen), else the slot to fill (a
// colliding older pair is overwritten: the cache only saves reads).
fn pr_cc_find(tok20: u64, holder20: u64) -> u64 {
    let h = wmul(load64(holder20) ^ load64(holder20 + 12) ^ load64(tok20 + 12), 0x9e3779b97f4a7c15);
    let c = (h >> 40) & (PR_CC - 1);
    let i = 0;
    while i < 4 fuel 4 {
        let e = pr_cck_at(c);
        if load64(e + 40) != pr_ccgen {
            return c;
        }
        if mem_eq(e, tok20, 20) == 1 && mem_eq(e + 20, holder20, 20) == 1 {
            return c;
        }
        c = (c + 1) & (PR_CC - 1);
        i = i + 1;
    }
    store64(pr_cck_at(c) + 40, 0);
    return c;
}

// 1 when TIP-20 tok20's currency at the parent is "USD" (hd_usd_peek).
fn pr_usd(tok20: u64) -> u64 {
    hd_zero(bufaddr(pr_k), 32);
    store8(bufaddr(pr_k) + 31, HD_T20_CURRENCY);
    if tp_if_sload(tok20, bufaddr(pr_k), bufaddr(pr_v)) != IfRes.Ok {
        return 0;
    }
    if load8(bufaddr(pr_v)) != 0x55 || load8(bufaddr(pr_v) + 1) != 0x53 || load8(bufaddr(pr_v) + 2) != 0x44 || load8(bufaddr(pr_v) + 31) != 6 {
        return 0;
    }
    return hd_iszero(bufaddr(pr_v) + 3, 28);
}

// 1 when entry s's fee payer can pay its max fee (pr_fee_class), as far as
// the parent state tells; the token it resolved into pr_tok (pr_tok_ok 1).
@pre(s < MP_N) fn pr_fee_ok(s: u64) -> u64 {
    pr_tok_ok = 0; prl_for(s);
    let k = PrFee(pr_fk[s]);
    if k == PrFee.None {
        return 1;
    }
    let payer = pr_payer_at(s);
    let w = pr_maxw_at(s);
    let tk = pr_ftok_at(s);
    pr_tok_ok = 1;
    if k == PrFee.Fixed {
        mem_copy(bufaddr(pr_tok), tk, 20);
        return pr_covers(bufaddr(pr_tok), payer, w);
    }
    hd_map(bufaddr(pr_k), payer, 20, HD_FM_USER);
    if tp_if_sload(hd_afm(), bufaddr(pr_k), bufaddr(pr_v)) != IfRes.Ok {
        pr_tok_ok = 0;
        return 1;
    }
    if hd_iszero(bufaddr(pr_v), 32) == 0 {
        mem_copy(bufaddr(pr_tok), bufaddr(pr_v) + 12, 20);
        return pr_covers(bufaddr(pr_tok), payer, w);
    }
    if (k == PrFee.Infer || (k == PrFee.Dex && hd_is_tip20(tk) == 1)) && pr_usd(tk) == 1 {
        mem_copy(bufaddr(pr_tok), tk, 20);
        return pr_covers(bufaddr(pr_tok), payer, w);
    }
    mem_copy(bufaddr(pr_tok), hd_a_path, 20);
    if hf_before(pr_shf, Hardfork.T13) || w_is_zero(w) {
        return pr_covers(bufaddr(pr_tok), payer, w);
    }
    if pr_covers(bufaddr(pr_tok), payer, w) == 1 {
        return 1;
    }
    mem_copy(bufaddr(pr_tok), hd_a_ousd, 20);
    return pr_covers(bufaddr(pr_tok), payer, w);
}

// The access key check of keychain entry s (pr_key_class) at the parent, as
// prepare_keychain and the fee's spend (authorize_transfer) make it: 1 ok,
// 0 held (no such key yet, another signature type, or the fee over its
// spending limit for pr_tok), 2 for good (the key is revoked or expired at
// the block's timestamp). The spend is the fee collected, ceil(gas_limit *
// effective gas price / 1e12) at the block's base fee, and only when the
// sender pays.
@pre(s < MP_N) fn pr_key_ok(s: u64) -> u64 {
    let k = PrKey(pr_kc[s]);
    if k == PrKey.None {
        return 1;
    }
    let snd = pr_from_at(s);
    let kid = pr_kid_at(s);
    let lim = 1;
    if k == PrKey.Key {
        hd_map(bufaddr(pr_k), snd, 20, HD_KC_KEYS);
        hd_map2(bufaddr(pr_k), kid, 20, bufaddr(pr_k));
        if tp_if_sload(hd_akc(), bufaddr(pr_k), bufaddr(pr_v)) != IfRes.Ok {
            return 1;
        }
        if load8(bufaddr(pr_v) + 21) != 0 {
            return 2;                // KeyAlreadyRevoked
        }
        let expiry = 0;
        let i = 23;
        while i < 31 fuel 8 {
            expiry = (expiry << 8) | load8(bufaddr(pr_v) + i);
            i = i + 1;
        }
        if expiry == 0 {
            return 0;                // KeyNotFound: it may be authorized later
        }
        if pr_now >= expiry {
            return 2;                // KeyExpired
        }
        if (pr_kka[s] == 1 || hf_at(pr_shf, Hardfork.T1)) && load8(bufaddr(pr_v) + 31) != pr_kty[s] && pr_kty[s] != 3 {
            return 0;                // SignatureTypeMismatch
        }
        lim = load8(bufaddr(pr_v) + 22);      // enforce_limits
    }
    if lim == 0 || pr_tok_ok == 0 || mem_eq(pr_payer_at(s), snd, 20) == 0 {
        return 1;
    }
    // the fee collected
    w_set64(bufaddr(pr_bw), pr_base);
    w_add(bufaddr(pr_bw), bufaddr(pr_bw), pr_prw_at(s));
    if w_lt(pr_mfw_at(s), bufaddr(pr_bw)) {
        w_copy(bufaddr(pr_bw), pr_mfw_at(s));
    }
    hd_spend(bufaddr(pr_w), pr_g[s], bufaddr(pr_bw));
    if w_is_zero(bufaddr(pr_w)) {
        return 1;
    }
    if k == PrKey.Inline {
        // the last entry for the token, else 0
        let j = pr_kl[s];
        if j > PR_KL { exit(95); }   // pr_klim_at's halt on the first entry read
        while j > 0 fuel PR_KL {
            j = j - 1;
            let o = pr_klim_at(s, j);
            if mem_eq(o, bufaddr(pr_tok), 20) == 1 {
                return w_gt(bufaddr(pr_w), o + 32) == 0;
            }
        }
        return 0;
    }
    // spending_limits[keccak(account || key)][token]: remaining, then
    // (from T3) max | period << 128 | period_end << 192
    mem_copy(pr_xbuf, snd, 20);
    mem_copy(pr_xbuf + 20, kid, 20);
    keccak256(pr_xbuf, 40, bufaddr(pr_k));
    hd_map(bufaddr(pr_k), bufaddr(pr_k), 32, HD_KC_LIMITS);
    hd_map2(bufaddr(pr_k), bufaddr(pr_tok), 20, bufaddr(pr_k));
    if tp_if_sload(hd_akc(), bufaddr(pr_k), bufaddr(pr_v)) != IfRes.Ok {
        return 1;
    }
    w_from_be(bufaddr(pr_bw), bufaddr(pr_v), 0, 32);
    if hf_at(pr_shf, Hardfork.T3) {
        let rmax = hd_is_max32(bufaddr(pr_v));
        hd_add32(bufaddr(pr_k), bufaddr(pr_k), 1);
        if tp_if_sload(hd_akc(), bufaddr(pr_k), bufaddr(pr_v)) != IfRes.Ok {
            return 1;
        }
        if hd_iszero(bufaddr(pr_v) + 8, 8) == 0 {
            // periodic: an exhausted one is stored as max from T7; past
            // its period end it starts again at max
            if hf_at(pr_shf, Hardfork.T7) && rmax == 1 {
                w_zero(bufaddr(pr_bw));
            }
            let pend = 0;
            let i = 0;
            while i < 8 fuel 8 {
                pend = (pend << 8) | load8(bufaddr(pr_v) + i);
                i = i + 1;
            }
            if pr_now >= pend {
                w_from_be(bufaddr(pr_bw), bufaddr(pr_v), 16, 16);
            }
        }
    }
    return w_gt(bufaddr(pr_w), bufaddr(pr_bw)) == 0;
}

// 1 when expiring entry s's replay hash is marked seen at the parent
// (NonceManager expiring_nonce_seen[hash] after the block's timestamp).
@pre(s < MP_N) fn pr_seen(s: u64) -> u64 {
    if mh_held(s) == 1 { return 1; }   // an unfinalized ancestor's: node/pr_held.tl
    hd_seen_at(bufaddr(pr_k), pr_xh_at(s), pr_xs_at(s), mp_hash_of(s), pr_xs != 0);
    if tp_if_sload(pr_anon(), bufaddr(pr_k), bufaddr(pr_v)) != IfRes.Ok {
        return 0;
    }
    let v = hd_be64(bufaddr(pr_v));
    return v != 0 && v > pr_now;
}

// Takes entry s (at its lane's nonce) into the block if it passes its
// time, expiring nonce and fee checks and fits: 1 taken.
@pre(s < MP_N) fn pr_try(s: u64) -> u64 {
    let now = pr_now;
    if pr_vb[s] != 0 && now >= pr_vb[s] {
        vt_n_build_expired = wadd(vt_n_build_expired, 1);
        mp_drop(s);
        return 0;
    }
    let wait = 0;
    if pr_va[s] != 0 && now < pr_va[s] {
        wait = 1;
    }
    if pr_nchk[s] == PrNonce.Exp {
        if pr_vb[s] == 0 || (hf_before(pr_shf, Hardfork.T12) && pr_non[s] != 0) {
            vt_n_build_expired = wadd(vt_n_build_expired, 1);
            mp_drop(s);
            return 0;
        }
        if pr_seen(s) == 1 {
            // replayed: for good when the parent is the finalized tip,
            // else it may be an unfinalized ancestor's (as for nonces)
            vt_n_build_expired = wadd(vt_n_build_expired, 1);
            if pr_nanc == 0 {
                mp_drop(s);
            }
            return 0;
        }
        let maxs = 30;
        if hf_at(pr_shf, Hardfork.T11) {
            maxs = 300;
        }
        if pr_vb[s] > wadd(now, maxs) {
            wait = 1;
        }
    }
    if wait == 1 {
        if pr_timec[s] == 0 {
            pr_timec[s] = 1;
            vt_n_build_time = wadd(vt_n_build_time, 1);
        }
        return 0;
    }
    // a max fee per gas below the block's base fee does not import here
    // (handler.tl hd_inv(1)); tempo's pool keeps such a transaction queued
    // until the base fee comes down, so it is held, never executed and
    // struck (under load the base fee rises past the max fee of many)
    if pr_mf[s] < pr_base {
        if pr_bfc[s] == 0 {
            pr_bfc[s] = 1;
            vt_n_build_basefee = wadd(vt_n_build_basefee, 1);
        }
        return 0;
    }
    let fk = 1;
    if pr_fee_ok(s) == 0 {
        fk = 0;
    } else {
        fk = pr_key_ok(s);
    }
    if fk != 1 {
        if pr_feec[s] == 0 {
            pr_feec[s] = 1;
            vt_n_build_fee = wadd(vt_n_build_fee, 1);
        }
        // a revoked or expired key: for good when the parent is the
        // finalized tip (else an unfinalized ancestor may have done it)
        if fk == 2 && pr_nanc == 0 {
            mp_drop(s);
        }
        return 0;
    }
    let g = pr_g[s];
    // gas limits overstate the gas a tx uses (the load's transfers use
    // 33,000 of their 300,000), so the selection takes up to PR_GAS_OVER
    // blocks' worth of them (at 4, 6,666 such transfers a 500M block, 44%
    // of the 15,100 that fit, while tempo's builder filled its blocks) and the build execution ends the block when
    // the next tx's limit no longer fits the gas left (import.tl); the
    // fallback, which executes without leaving any out, selects exactly
    let over = PR_GAS_OVER;
    if pr_strict == 1 {
        over = 1;
    }
    let b = wadd(wadd(pr_bytes, mp_len[s]), 8);
    if g > pr_glim || wadd(pr_sum, g) > wmul(pr_glim, over) || (pr_pay[s] == 0 && wadd(pr_npsum, g) > wmul(pr_gen, over)) || b > pr_budget {
        vt_n_build_gas = wadd(vt_n_build_gas, 1);
        return 0;
    }
    let ns = pr_nsel;
    if ns >= PR_MAXTX { rt_fatal(99); return 0; }   // where the old store trapped
    pr_sum = wadd(pr_sum, g);
    if pr_pay[s] == 0 {
        pr_npsum = wadd(pr_npsum, g);
    }
    pr_bytes = b;
    pr_sel[ns] = s;
    pr_nsel = ns + 1;
    pr_mark[s] = pr_bid;
    return 1;
}

// --- sender recovery workers -------------------------------------------------
// Classification's cost is the sender's recovery (secp256k1, 55 us a
// transaction): on one core with the build, the verification of peers'
// blocks and the network, a validator classified a few thousand arrivals a
// second, so at 6,000 tx/s builds found their entries unclassified and the
// selection spent its whole budget recovering senders. rcw_start forks
// rcw_n worker processes that share one anonymous mapping with the
// validator: a ring of RCW_N jobs of RCW_SZ bytes. rcw_dispatch copies each
// new mempool entry (up to RCW_PAY bytes) into the next job; worker w takes
// the jobs at positions w, w + rcw_n, ... in order, decodes the transaction
// and recovers its sender with the same code pr_classify runs
// (recover_sender: what it returns is a function of the bytes alone), and
// pr_classify takes the result instead of recovering again when the job
// holds the entry's hash. A job is reused only once its worker is done
// with it; with no free job the entry is classified here as before.
// A worker also classifies the transaction (rcw_cls; a 0x76 one unless
// signed through a keychain, whose pr_key_class reads state, and a few
// others): what pr_classify takes from its bytes alone under the fork the
// validator last posted (rcw_ctl), so pr_classify neither decodes it nor
// encodes it again, nor hashes a 0x76 one's replay hash (two keccaks of
// its signing payload on the validator's thread before); under another
// fork it classifies it itself.
// Job layout: 0 posted (position + 1), 8 done (position + 1), 16 length,
// 24 recover_sender's code, 32 sender (20), 56 keychain user flag, 57
// inner signature type, 58 1 when the sender came with the job (the
// validator's sender cache: not a 0x76 one, the worker only classifies
// it), 59 1 when the worker only recovers the sender (pr_cls_skip: no
// rcw_cls), 64 access key id (20), 96 hash (32), then
// rcw_cls's: 128 the fork + 1 it classified under (0: not classified), 136
// gas limit, 144 max fee per gas (saturated), 152 is_payment, 160 nonce,
// 168 nonce check (PR_N_*), 176 fee check (PR_F_*), 184 its token (20),
// 216 max fee (a word), and for a 0x76 one: 248 valid_after, 256
// valid_before, 264 the fee payer (20), 288 the replay hash (an expiring
// nonce) or the nonce key (a 2D one), 320 1 when classified by
// rcw_cls, and for an expiring nonce 384 its seen slot and 416 that
// slot's hashed key (node/handler.tl hd_seen_pair); then from 448 the bytes.
const RCW_N = 65536;                // a ring of arrivals: over a second at 40,000 tx/s
const RCW_SZ = 1344;
const RCW_HDR = 448;
const RCW_PAY = 896;               // RCW_SZ - RCW_HDR
const RCW_W = 168;                 // RCW_SZ / 8: a job's words
const RCW_RING = 88084480;         // RCW_N * RCW_SZ + 4096: the jobs, then the fork word's page
const RCW_CTL = 88080384;          // RCW_N * RCW_SZ: the fork word's offset
const RCW_C_HF = 128;
const RCW_A_VA = 248;
const RCW_A_VB = 256;
const RCW_A_PAY = 264;
const RCW_A_H = 288;
const RCW_A_ON = 320;
const RCW_A_XS = 384;
var vt_n_rcw_cls: u64;             // classifications that took a worker's
// 1 while this validator proposes through xe's pipeline (xe/xe_glue.tl,
// a lone validator), which takes only an entry's sender from the mempool
// (xe/xe_src.tl xsv_v0_sender: the sender cache's, else a worker's): no
// entry is classified ahead of a build (pr_preclassify), a worker gets no
// job whose sender the cache holds, and recovers the others without
// classifying them (rcw_cls). 0 (every other build and validator): as
// before. A proposal through the old path (a whole execution failed)
// classifies in its own selection (pr_select).
var pr_cls_skip: u64;
const RCW_MAXW = 16;
const RCW_WAIT_MS = 100;           // a job older than this is not waited for
var rcw_n: u64;                    // workers (0: none)
var rcw_pid: [u64; RCW_MAXW];      // worker w's pid (0: none, or not this process's)
// A recovery worker's pid waits in rcw_pid from its fork (rcw_fork) on;
// only rcw_park and rcw_unpark store into the table (122), and a fork whose
// worker is neither parked nor ended is 124. The workers run until the
// validator dies (each takes a PdArmed); the build child's copy of the
// table names its parent's workers and is forgotten (rcw_not_ours) before
// it builds (docs/TYPESTATE.md, RcWorker).
session RcWorker {
    -> RcLive by rcw_fork;
    RcLive -> by rcw_park;
    -> RcLive by rcw_unpark;
    RcLive -> by rcw_not_ours;
    parks rcw_pid;
}
@total fn rcw_park(w: u64, c: RcLive) -> u64 { rcw_pid[w % RCW_MAXW] = c; return 0; }
@total fn rcw_unpark(w: u64) -> RcLive { let c = rcw_pid[w % RCW_MAXW]; rcw_pid[w % RCW_MAXW] = 0; return c; }
@total fn rcw_not_ours(c: RcLive) -> u64 { return 0; }
// A forked child forgets its parent's workers.
@total fn rcw_own() -> u64 {
    let w = 0;
    while w < RCW_MAXW fuel RCW_MAXW {
        let c = rcw_unpark(w);
        if c != 0 { rcw_not_ours(c); }
        w = w + 1;
    }
    return 0;
}
var rcw_base: u64;                 // the shared ring (nd_mmap_shared(RCW_RING), or 0)
var rcw_post: u64;                 // next position to post at
var rcw_q: u64;                    // mempool ring position dispatched up to
var rcw_jp: [u64; MP_N];           // entry: its job's position + 1, 0 none
var rcw_ts: [u8; 16];              // nanosleep's timespec
// 1 in the forked speculative builder (pr_fx_child): it reads the jobs
// but posts none. Its posts took ring positions the validator then posted
// again: the workers had done the child's job at that position, so the
// validator's job there never ran, and its done word (the child's) made
// the slot look finished with the child's transaction's sender.
var rcw_ro: u64;
var vt_n_rcw_post: u64;            // jobs posted
var vt_n_rcw_hit: u64;             // classifications that took a worker's sender
var vt_n_rcw_full: u64;            // entries not posted: no free job
var vt_n_rcw_cached: u64;          // entries whose sender the cache held (not recovered again)
var vt_n_sel_wait: u64;           // selections that left recent arrivals to the workers

@span(return, RCW_SZ) fn rcw_job(p: u64) -> u64 {
    if rcw_base == 0 { exit(95); }
    return mem_sl(rcw_base, RCW_RING, (p % RCW_N) * RCW_SZ, RCW_SZ);
}
// The shared fork word (after the ring): fork + 1.
@span(return, 8) fn rcw_ctl() -> u64 {
    if rcw_base == 0 { exit(95); }
    return mem_sl(rcw_base, RCW_RING, RCW_CTL, 8);
}
// The proposer's world seam (tl0c/det.tl): its sleep, and forking and probing its worker and speculative-build children.
world propose_os {
    clock: rcw_nap;
    spawn: rcw_fork, pr_dk_dead, pr_fx_zgone, pr_fx_spawn;
}
// Sleeps ns nanoseconds.
@total fn rcw_nap(ns: u64) -> u64 {
    store64(bufaddr(rcw_ts), 0);
    store64(bufaddr(rcw_ts) + 8, ns);
    return syscall6(35, bufaddr(rcw_ts), 0, 0, 0, 0, 0);
}

// Worker w: runs the jobs of its positions until the validator exits.
// The jobs already posted at its next positions (up to TL_SIGBATCH,
// imp_sigbatch) go as one batch: each is decoded and classified, a plain
// secp256k1 sender queued (crypto/hooks.tl srq_arm: the address lands in
// the job's sender), then the queue is recovered at once (srq_flush:
// ec_recover_batch's two shared inversions) and the jobs are marked done
// in order.
var rcw_bpos: [u64; 256];          // batch job k: its queue position + 1, 0 recovered at once
@run(report) fn rcw_worker(w: u64, armed: PdArmed) -> u64 {
    let nb = pr_x_sigbatch();
    if nb == 0 {
        nb = 1;
    }
    // the batch size starts at 1 after a wait and doubles while the
    // backlog fills it, so the first job of a burst (an RPC batch whose
    // senders pl_rec_take waits for in order) comes back as fast as before
    let cur = 1;
    let p = w;
    let idle = 0;
    while 1 fuel 18446744073709551615 {
        let j = rcw_job(p);
        if load64(j) != wadd(p, 1) {
            cur = 1;
            idle = wadd(idle, 1);
            if idle % 4096 == 0 && nd_getppid() != pr_ppid {
                syscall6(60, 0, 0, 0, 0, 0, 0);
            }
            rcw_nap(200000);                   // 0.2 ms
            continue;
        }
        idle = 0;
        let m = 0;
        let q = p;
        while m < cur && m < 256 && load64(rcw_job(q)) == wadd(q, 1) fuel 256 {
            rcw_bpos[m] = 0;
            let jq = rcw_job(q);
            let pos = srq_arm(jq + 32);
            if cur == 1 {
                srq_disarm();
            }
            rcw_qpos = pos;
            rcw_one(jq);
            srq_disarm();
            if srq_n > pos {
                rcw_bpos[m] = wadd(pos, 1);
            }
            m = m + 1;
            q = wadd(q, rcw_n);
        }
        srq_flush();
        let k = 0;
        q = p;
        while k < m && k < 256 fuel 256 {
            let jk = rcw_job(q);
            let bp = rcw_bpos[k];
            if bp > 256 { rt_fatal(97); return 0; }
            if bp != 0 {
                store64(jk + 24, srq_rc[bp - 1]); if load8(jk + 59) == 0 && prl_late(jk) == 1 { rcw_one(jk); }   // node/pr_lane.tl
            }
            store8(jk + 59, 0);              // clear for the job's next poster (not all set it)
            store64(jk + 8, wadd(q, 1));
            k = k + 1;
            q = wadd(q, rcw_n);
        }
        p = q;
        if m == cur && cur < nb {
            cur = cur * 2;
            if cur > nb {
                cur = nb;
            }
        }
    }
    syscall6(60, 0, 0, 0, 0, 0, 0);
    return 0;
}

// Worker: decodes job j's transaction, recovers its sender (or queues it:
// srq_arm) and classifies it; the job's code, not its done word.
@grant(decode) @span(j, RCW_SZ) fn rcw_one(j: u64) -> u64 {
    let len = load64(j + 16);
    mp_raw[0] = j + RCW_HDR;
    mp_cap[0] = len;                 // the job holds len bytes there (mp_raw_of)
    mp_len[0] = len;
    // decoded alone, as a block's list item (pr_item), not inside a
    // one-transaction block: nothing here reads a header, and vt_decode's
    // seal re-encoded and hashed one (~600 bytes) for every job
    pr_p = 0;
    pr_item(0);
    let rc = 2;
    store8(j + 56, 0);
    store8(j + 57, 0);
    store64(j + RCW_C_HF, 0);
    store64(j + RCW_A_ON, 0);
    let t = vt_decode_tx(pr_buf, pr_p);
    if t != 0 {
        if load8(j + 58) == 1 {
            rc = IfRes.Ok;              // the sender came with the job (a 0x76 one's not through a keychain)
        } else {
            rc = recover_sender(t, j + 32);
            if TxType(pool_o(t)) == TxType.Tempo && rc == IfRes.Ok && sg_user != 0 {
                store8(j + 56, 1);
                store8(j + 57, sg_prim & 255);   // (an SG_* type)
                mem_copy(j + 64, sh_buf + 64, 20);
            }
        }
        if rc == IfRes.Ok && load8(j + 59) == 0 {
            rcw_cls(t, j, len);
        }
    }
    store8(j + 58, 0);
    store64(j + 24, rc);
    return 0;
}

// Worker: pr_classify's fields of decoded tx t (job j, len bytes, its
// sender recovered into the job) under the fork in rcw_ctl, the job's fork
// word last; nothing when the bytes are not canonical or a system tx
// (pr_classify refuses those itself). A 0x76 one also gets its validity
// window, fee payer and the replay hash or nonce key, unless signed
// through a keychain (pr_key_class reads state), with a fee payer
// signature (whose recovery could join the worker's batch), with its
// sender still queued for that batch (srq_arm: in the job only at the
// srq_flush), or tx_sbn. Its own copies of slot 0's pr_* entries are the
// scratch.
var rcw_qpos: u64;                 // srq_n before the job's recovery (rcw_worker)
// rcw_cls's work on a job's transaction (at most RCW_PAY = 896 bytes) has
// static bounds (node/enc_bnd.tl): the encoding check (eb_canon), the nonce
// (eb_nonce, an expiring nonce's replay hash from the bytes), the fee check
// (eb_fee) and is_payment (eb_paym). @insns: its static bound (2026-11-29),
// keccak256's computed @jit form included, a ratchet that only goes down.
// Measured (instructions:u, T15) 20,827
// for a 252-byte txgen transfer with keccak's JIT, at most 126,925 over
// tests/node/enc_bnd's transactions; target 16,000 (4 us on a worker at
// 4 GHz).
@insns(663138)
@ensures(result == 0)
@grant(decode) @span(j, RCW_SZ) fn rcw_cls(t: u64, j: u64, len: Len) -> u64 {
    let hf1 = load64(rcw_ctl());
    let aa = TxType(pool_o(t)) == TxType.Tempo;
    if hf1 == 0 || (aa && (load8(j + 56) != 0 || srq_n > rcw_qpos || tx_sbn(t) == 1 || pool_p(fld(pool_v(t), T_FEE_PAYER)) != 0)) { return 0; }
    let hf = Hardfork(hf1 - 1);    // rcw_ctl holds imp_hf_at's ordinal + 1 (Hardfork's gate list)
    if len > RCW_PAY || eb_canon(t, mem_sl(j, RCW_SZ, RCW_HDR, len), len) == 0 || imp_is_system(t) == 1 { return 0; }
    pr_g[0] = imp_tx_gaslim(t);
    w_copy(pr_from, j + 32);         // 32-byte cells: slot 0's padding is the worker's scratch
    if eb_nonce(t, hf, mem_sl(j, RCW_SZ, 32, 20), j + 96) == 0 || eb_fee(t, hf) != 1 { return 0; }
    let pm = eb_paym(t, hf);
    if pm > 1 { return 0; }
    store64(j + 160, pr_non[0]); store64(j + 168, pr_nchk[0]);
    store64(j + 136, pr_g[0]); store64(j + 144, pr_tx_maxfee(t));
    store64(j + 152, pm); store64(j + 176, pr_fk[0]);
    w_copy(j + 184, pr_ftok);        // its bytes 204..216 are read by nobody
    w_copy(j + 216, pr_maxw);
    if aa {
        store64(j + RCW_A_VA, pr_va[0]); store64(j + RCW_A_VB, pr_vb[0]);
        w_copy(j + RCW_A_PAY, pr_payer);   // its last 12 bytes: RCW_A_H's, written next
        let hs = pr_nkey;            // a 2D nonce's key, or an expiring one's replay hash
        if pr_nchk[0] == PrNonce.Exp { hs = pr_xh; hd_seen_pair(j + RCW_A_XS, pr_xh_at(0), mem_sl(pr_xbufm(), PR_XBUF, 0, 64)); }
        w_copy(j + RCW_A_H, hs);
        store64(j + RCW_A_ON, 1); prl_job(j);   // node/pr_lane.tl
    }
    store64(j + RCW_C_HF, hf1);
    return 0;
}

// pr_classify of entry s taken from its worker's classification (node/
// admok.tl ak_admit filled it from its own copy of the job): linked, 1.
@ensures(result == 1) fn rcw_take_cls(s: u64, hf: Hardfork) -> u64 {
    if pr_lhf == hf_num(hf) + 1 {
        pr_link(s);
    }
    return 1;
}

// Forks n workers (at most RCW_MAXW) over a fresh shared ring: n started.
fn rcw_start(n: u64) -> u64 {
    if n == 0 || rcw_n != 0 {
        return 0;
    }
    if n > RCW_MAXW {
        n = RCW_MAXW;
    }
    pr_init();
    if imp_p_hash == 0 {
        imp_p_hash = nd_alloc(32);   // the workers' (forked before imp_init), here rather than in each worker's loop
    }
    rcw_base = nd_mmap_shared(RCW_RING);
    nd_pool_note(rcw_base, RCW_RING, ND_P_RCW_BASE);    // halts when the mapping fails
    rcw_n = n;
    let i = 0;
    pr_ppid = nd_getpid();
    while i < n fuel RCW_MAXW {
        let c = rcw_fork(i);
        if c == 0 {
            // a worker that did not start leaves its positions unserved:
            // the validator classifies them itself after RCW_WAIT_MS
            rcw_n = i;
            if i == 0 {
                rcw_base = 0;
            }
            return i;
        }
        rcw_park(i, c);
        i = i + 1;
    }
    return n;
}

// Forks worker i (rcw_worker serves its positions until the validator
// dies): its pid, 0 when the fork failed.
fn rcw_fork(i: u64) -> RcLive {
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 { ly_child(); rcw_worker(i, imp_pdeath_lfd(pr_ppid)); }
    if pid > 18446744073709547520 { return 0; }
    return pid;
}

// Posts the mempool's new entries to the workers.
@run(report) fn rcw_dispatch() -> u64 {
    if rcw_n == 0 || rcw_ro == 1 {
        return 0;
    }
    // the fork of a block on the tip, for rcw_cls (a block past a fork
    // boundary classifies what was done under the old one itself)
    let pms: u64 = imp_p_ms;
    store64(rcw_ctl(), wadd(imp_hf_at(wadd(pms, 1) / 1000), 1));
    let q = rcw_q;
    if q < mp_head {
        q = mp_head;
    }
    let c = 0;                       // (the ring holds at most MP_N)
    while q < mp_tail && c < MP_N fuel MP_N {
        c = c + 1;
        let s = mp_slot(q);
        // an entry the RPC pool admitted holds the job its sender came
        // from already (node/val_rpc.tl pl_rec_take)
        // a sender the cache holds (mempool.tl sc_get) comes with the job,
        // which the worker then only classifies; a 0x76 one signed through
        // a keychain, which a worker does not classify (rcw_cls), is
        // not posted (pr_classify takes it)
        let ce = 0;
        let kc = 0;                      // its keychain flag
        if mp_st[s] == MpState.New && mp_len[s] <= RCW_PAY && rcw_state(s) == 0 && sc_get(mp_hash_of(s)) != 0 {
            let e = sc_slot(mp_hash_of(s));  // the entry sc_get found
            ce = e;
            kc = load8(e + 52);
        }
        if ce != 0 && (pr_cls_skip == 1 || (load8(mp_raw_of(s, 1)) == 0x76 && kc != 0)) {
            vt_n_rcw_cached = wadd(vt_n_rcw_cached, 1);
        } else if mp_st[s] == MpState.New && mp_len[s] <= RCW_PAY && rcw_state(s) == 0 {
            let p = rcw_post;
            let j = rcw_job(p);
            if p >= RCW_N && load64(j + 8) != wadd(p - RCW_N, 1) {
                vt_n_rcw_full = wadd(vt_n_rcw_full, 1);
                break;                   // its worker is a ring behind
            }
            store64(j + 8, 0);
            let n = mp_len[s];
            mem_copy(j + RCW_HDR, mp_raw_of(s, n), n);
            store64(j + 16, n);
            store8(j + 59, pr_cls_skip & 1);
            mem_copy(j + 96, mp_hash_of(s), 32);
            if ce != 0 {
                mem_copy(j + 32, ce + 32, 20);
                store8(j + 58, 1);
                vt_n_rcw_cached = wadd(vt_n_rcw_cached, 1);
            }
            store64(j, wadd(p, 1));
            rcw_jp[s] = wadd(p, 1);
            rcw_post = wadd(p, 1);
            vt_n_rcw_post = wadd(vt_n_rcw_post, 1);
        }
        q = q + 1;
    }
    rcw_q = q;
    return 0;
}

// Waits (at most 5 s) until the workers finished every job posted: for
// drivers whose proposals must come out the same with workers.
fn rcw_drain() -> u64 {
    if rcw_n == 0 || rcw_post == 0 {
        return 1;
    }
    let t0 = imp_now_ms();
    let w = 0;
    while w < rcw_n && w < RCW_MAXW && w < rcw_post fuel RCW_MAXW {
        let p = wsub(wsub(rcw_post, 1), w);
        let k = 0;                   // (the 5 s end it first)
        while k < 100000000 && load64(rcw_job(p) + 8) != wadd(p, 1) fuel 100000000 {
            k = k + 1;
            if imp_now_ms() > wadd(t0, 5000) {
                return 0;
            }
            rcw_nap(50000);
        }
        w = w + 1;
    }
    return 1;
}

// Entry s's job: 0 none (or another entry's by now), 1 done (rcw_res its
// job), 2 still with its worker.
var rcw_res: u64;
var rcw_rp: u64;                   // rcw_res's ring position
fn rcw_state(s: u64) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    let jp = rcw_jp[s];
    if rcw_n == 0 || jp == 0 {
        return 0;
    }
    let p = jp - 1;
    if wadd(p, RCW_N) < rcw_post {
        return 0;
    }
    let j = rcw_job(p);
    if load64(j) != jp || mem_eq(j + 96, mp_hash_of(s), 32) == 0 {
        return 0;
    }
    if load64(j + 8) != jp {
        return 2;
    }
    rcw_res = j;
    rcw_rp = p;
    return 1;
}

// 1 when entry s waits on a worker that should finish soon: the
// classification passes stop there rather than recover it themselves.
fn rcw_pending(s: u64, now: u64) -> u64 {
    if mp_st[s] != MpState.New || rcw_state(s) != 2 {
        return 0;
    }
    return now < wadd(mp_t[s], RCW_WAIT_MS);
}

// Picks the block's transactions from the mempool into pr_sel.
// Classifies (decodes, recovers the sender of, pr_classify) the entries
// that arrived since the last call, in arrival order, for up to max_ms: the
// glue calls it after each finalized block, so a proposal's selection
// finds them classified instead of classifying a few seconds of arrivals
// inside its build deadline (at 1,200 tx/s that was 74 of a build's 79
// ms). What it caches depends on the fork only (pr_hf), never on the state.
var pr_pcq: u64;                   // ring position classified up to
var vt_n_preclass: u64;            // entries classified ahead of a build
fn pr_preclassify(ts_ms: u64, max_ms: Millis) -> u64 {
    if mp_live == 0 {
        return 0;
    }
    if pr_cls_skip == 1 {
        rcw_dispatch();              // xe's proposals: senders only (pr_cls_skip)
        return 0;
    }
    pr_init();
    let hf = imp_hf_at(ts_ms / 1000);
    if pr_lhf != hf_num(hf) + 1 {
        pr_lreset(hf);
    }
    let t0 = imp_now_ms();
    let q = pr_pcq;
    if q < mp_head {
        q = mp_head;
    }
    let n = 0;
    rcw_dispatch();
    let nb = pr_x_sigbatch();
    pr_dfr_on = 0;
    if nb > 1 {
        pr_dfr_on = 1;
    }
    let c = 0;                       // (the ring holds at most MP_N)
    while q < mp_tail && c < MP_N fuel MP_N {
        c = c + 1;
        let s = mp_slot(q);
        if rcw_pending(s, t0) == 1 {
            break;                   // its worker is on it
        }
        if mp_st[s] == MpState.New || (mp_st[s] == MpState.Ok && pr_hf[s] != hf_num(hf) + 1) {
            pr_classify(s, ts_ms, 0, hf);
            if pr_dqn >= nb {
                pr_dresolve(hf);
            }
            n = wadd(n, 1);
            if n % 32 == 0 && imp_now_ms() >= wadd(t0, max_ms) {
                q = q + 1;
                break;
            }
        } else if mp_st[s] == MpState.Ok && pr_eln[s] == 0 {
            pr_link(s);
        }
        q = q + 1;
    }
    pr_dresolve(hf);
    pr_dfr_on = 0;
    pr_pcq = q;
    vt_n_preclass = wadd(vt_n_preclass, n);
    return n;
}

fn pr_select(ts_ms: u64, view: View) -> u64 {
    pr_nsel = 0;
    pr_ccgen = wadd(pr_ccgen, 1);            // a new parent: no cached balance holds
    if mp_live == 0 {
        return 0;
    }
    let hf = imp_hf_at(ts_ms / 1000);
    pr_now = ts_ms / 1000;
    pr_shf = hf;
    pr_base = imp_next_base_fee(pr_now);
    let gl = imp_p_gas_limit;
    let general = imp_general_gas(hf, gl, gl / 10);   // pre-T1 (so pre-T4): a tenth shared
    pr_glim = gl;
    pr_gen = general;
    if vt_extra_n > PR_CAP - 65536 { rt_fatal(97); return 0; }
    pr_budget = wsub(PR_CAP - 65536, vt_extra_n);
    pr_sum = 0;
    pr_npsum = 0;
    pr_bytes = 0;
    pr_bid = wadd(pr_bid, 1);
    // As many transactions as the build's measured work per transaction
    // says fit in what is left of the deadline (an eighth more, as the
    // execution's own deadline cuts the rest): selecting past the block
    // (every later entry of a lane parked, every unclassified one
    // classified) took 470 ms of a build at 7,000 tx/s.
    let maxn = PR_MAXTX;
    pr_selcap = 0;
    if vt_build_ms > 0 && pr_xns > 0 {
        let el = wsub(imp_now_ms(), pr_t0);
        let left = 0;
        if vt_build_ms > el {
            left = vt_build_ms - el;
        }
        let dv = wadd(pr_xns, pr_zns);
        if dv == 0 { rt_fatal(97); return 0; }   // (0 only when the sum wraps)
        let c = wadd(wmul(wmul(left, 1000000) / dv, 9) / 8, 64);
        if c < maxn {
            maxn = c;
            pr_selcap = c;
        }
    } else if vt_build_ms > 0 && PR_COLD < maxn {
        maxn = PR_COLD;
        pr_selcap = PR_COLD;
    }
    let over = PR_GAS_OVER;
    if pr_strict == 1 {
        over = 1;
    }
    // The arrivals not classified yet (pr_preclassify classifies most
    // between messages) are classified and linked on their lanes.
    let st0 = imp_now_ms();
    let su0 = imp_now_us();
    if pr_lhf != hf_num(hf) + 1 {
        pr_lreset(hf);
    }
    let q = pr_pcq;
    if q < mp_head {
        q = mp_head;
    }
    let nc = 0;
    rcw_dispatch();
    let nb = pr_x_sigbatch();
    pr_dfr_on = 0;
    if nb > 1 {
        pr_dfr_on = 1;
    }
    let cq = 0;                      // (the ring holds at most MP_N)
    while q < mp_tail && cq < MP_N fuel MP_N {
        cq = cq + 1;
        let s = mp_slot(q);
        if rcw_pending(s, st0) == 1 {
            // arrived in the last RCW_WAIT_MS and its worker is on it: it
            // and what arrived after it wait for the next block
            vt_n_sel_wait = wadd(vt_n_sel_wait, 1);
            break;
        }
        q = q + 1;
        if mp_st[s] == MpState.New || (mp_st[s] == MpState.Ok && pr_hf[s] != hf_num(hf) + 1) {
            pr_classify(s, ts_ms, view, hf);
            if pr_dqn >= nb {
                pr_dresolve(hf);
            }
            nc = wadd(nc, 1);
            // at most half the selection's budget: the rest is the
            // merge's, which takes the transactions (a backlog of
            // arrivals the idle classification did not reach took all of
            // it, and builds of a few dozen at 6,000 tx/s)
            if vt_sel_ms > 0 && nc % 32 == 0 && imp_now_ms() >= wadd(st0, vt_sel_ms / 2) {
                vt_n_sel_slow = wadd(vt_n_sel_slow, 1);
                break;
            }
        } else if mp_st[s] == MpState.Ok && pr_eln[s] == 0 {
            pr_link(s);
        }
    }
    pr_dresolve(hf);
    pr_dfr_on = 0;
    pr_pcq = q;
    let su1 = imp_now_us();
    pr_stg[PR_G_CLS] = wadd(pr_stg[PR_G_CLS], wsub(su1, su0));
    // Every lane on the heap unresolved, keyed by its earliest live entry
    // (pr_lmin): the merge reads a lane's nonce in the parent state
    // (pr_lresolve, which puts it back at its entry at that nonce) only
    // when the lane reaches the heap's top, so a selection reads the
    // nonces of the lanes ahead of where it stops, not of every lane
    // holding entries (reading all 7,500 lanes up front took 106 ms of a
    // selection at 2,000 tx/s, p99 345 ms, before the merge took a
    // transaction).
    pr_nh = 0;
    let i = pr_nact;
    if i > PR_LMAX { rt_fatal(97); return 0; }
    while i > 0 fuel PR_LMAX {
        i = i - 1;
        if i < pr_nact {
            let l = pr_lact[i];
            if l >= PR_LMAX { rt_fatal(97); return 0; }
            let p = pr_lnext(pr_lhd[l]);
            if p != MP_NONE {
                pr_hpush_k(l, p, pr_lmin(p, l));
            }
        }
    }
    vt_n_lanes = pr_nact;
    let su2 = imp_now_us();
    let lr0 = pr_stg[PR_G_LRES];
    // the merge's deadline: the budget's end, and at least half of it
    let sd = wadd(st0, vt_sel_ms);
    if wadd(imp_now_ms(), vt_sel_ms / 2) > sd {
        sd = wadd(imp_now_ms(), vt_sel_ms / 2);
    }
    // The cap again with what the classification left of the deadline:
    // each transaction the merge takes costs its own step, its execution
    // and its share of the seal (a cap fitted before a classification of
    // 60 ms selected what the execution's deadline then cut).
    if vt_build_ms > 0 && pr_xns > 0 {
        let el2 = wsub(imp_now_ms(), pr_t0);
        let left2 = 0;
        if vt_build_ms > el2 {
            left2 = vt_build_ms - el2;
        }
        let dv2 = wadd(wadd(pr_xns, pr_zns), pr_mns);
        if dv2 == 0 { rt_fatal(97); return 0; }
        let c2 = wadd(wmul(wmul(left2, 1000000) / dv2, 9) / 8, 64);
        if c2 < maxn {
            maxn = c2;
            pr_selcap = c2;
        }
    }
    let tm0 = imp_now_ms();
    let it = 0;
    while pr_nh > 0 && pr_nsel < maxn && it < PR_STEPS fuel PR_STEPS {
        // full: no transaction's gas or bytes fit any more
        if wadd(pr_sum, 21000) > wmul(pr_glim, over) || wadd(pr_bytes, 128) > pr_budget {
            vt_n_sel_full = wadd(vt_n_sel_full, 1);
            break;
        }
        it = it + 1;
        if vt_sel_ms > 0 && it % 64 == 0 && imp_now_ms() >= sd {
            vt_n_sel_slow = wadd(vt_n_sel_slow, 1);
            break;
        }
        let l = pr_hpop();
        if l >= PR_LMAX { rt_fatal(97); return 0; }
        if pr_lbid[l] != pr_bid {
            pr_lresolve(l);
            continue;
        }
        let s = pr_lcur[l];
        if pr_live(s) == 0 {
            let n = pr_lnext(s);
            if n != MP_NONE && n < MP_N && (l == PR_LOOSE || pr_lst[l] == MP_NONE || pr_non[n] == pr_lv[l]) {
                pr_hpush(l, n);
            }
            continue;
        }
        pr_lstep(l, s);
    }
    if it == PR_STEPS && pr_nh > 0 && pr_nsel < maxn { rt_fatal(97); return 0; }   // (the old loop's fuel)
    if pr_nsel >= maxn && maxn < PR_MAXTX {
        vt_n_sel_cap = wadd(vt_n_sel_cap, 1);
    }
    // the merge's own time: its lane nonce reads are PR_G_LRES's
    pr_stg[PR_G_MERGE] = wadd(pr_stg[PR_G_MERGE], wsub(wsub(imp_now_us(), su2), wsub(pr_stg[PR_G_LRES], lr0)));
    if pr_nsel >= PR_EST_MIN {
        let ms = wmul(wsub(imp_now_ms(), tm0), 1000000) / pr_nsel;
        if pr_mns == 0 {
            pr_mns = ms;
        } else {
            pr_mns = wadd(wmul(pr_mns, 3), ms) / 4;
        }
    }
    return pr_nsel;
}

// The state at the parent again: the tip, then the n ancestors in vt_chain
// (on the full state from the deepest one kept as an overlay: node/voter.tl
// vt_at).
@total fn pr_reapply(n: u64) -> u64 {
    return vt_at(n, 0, 0);
}

// The senders pr_classify recovered, as import.tl sender hints.
fn pr_hints() -> u64 {
    let k = 0;
    while k < pr_nsel && k < PR_MAXTX fuel PR_MAXTX {
        let s = pr_sel[k];
        // (pr_hs and pr_from are a slot's: a later entry in the slot,
        // not classified yet, has neither)
        if s < MP_N && pr_hs[s] == 1 && mp_st[s] == MpState.Ok {
            vtx_hint_flag(k, 0);
            mem_copy(vtx_hint_from(k), pr_from_at(s), 20);
        } else {
            vtx_hint_flag(k, 1);
        }
        k = k + 1;
    }
    imp_hint_n = pr_nsel;
    return 0;
}

// The transactions root of pr_sel into pr_txroot: 0, else an import code.
fn pr_root(ts: Millis, view: View) -> u64 {
    if pr_nsel == 0 {
        mem_copy(bufaddr(pr_txroot), bufaddr(pr_eroot), 32);
        return 0;
    }
    // from the entries' bytes (mp_raw: each one's EIP-2718 bytes, as
    // pr_block puts it in the block), the selection kept with it
    pr_rt_n = PR_MAXTX + 1;
    let r = trie_begin();
    let k = 0;
    while r == IfRes.Ok && k < pr_nsel && k < PR_MAXTX fuel PR_MAXTX {
        pr_rt_sel[k] = pr_sel[k];
        r = vt_root_put(k, pr_sel[k]);
        k = k + 1;
    }
    if r != IfRes.Ok || trie_root(bufaddr(pr_txroot)) != IfRes.Ok {
        return ImpErr.UnavTrie;
    }
    pr_rt_n = pr_nsel;
    return 0;
}

var pr_rt_sel: [u64; PR_MAXTX];   // the selection pr_root took last (pr_rt_n entries; pr_rt_same)
var pr_rt_n: u64;

// 1 when pr_sel is the selection pr_root took last: the block pr_block
// makes of it holds the bytes whose root that was (pr_seal: no imp_body).
@total fn pr_rt_same() -> u64 {
    if pr_rt_n != pr_nsel {
        return 0;
    }
    let k = 0;
    while k < pr_nsel && k < PR_MAXTX fuel PR_MAXTX {
        if pr_rt_sel[k] != pr_sel[k] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Executes the block of pr_sel once in build mode, leaving out each
// transaction that does not import and, after the deadline, the rest:
// 0 with pr_sel the transactions that executed and the roots in pr_*,
// else the import code.
@run(report) @after(pr_fee_own) @effect(build) @grant(decode) @roots(report) fn pr_build(ts: Millis, view: View) -> u64 {
    pr_skipped = 0;
    let len = pr_block(ts, view, bufaddr(pr_zero), bufaddr(pr_eroot), bufaddr(pr_eroot), bufaddr(pr_zero), 0);
    let e = vt_decode(pr_buf, len);
    if e != 0 {
        return e;
    }
    pr_hints();
    imp_build = 1;
    imp_b_skip = 1;
    imp_b_deadline = 0;
    if vt_build_ms > 0 {
        // leave the measured time sealing takes (at most a third)
        let z = wmul(pr_nsel, pr_zns) / 1000000;
        if z > vt_build_ms / 3 {
            z = vt_build_ms / 3;
        }
        imp_b_deadline = wsub(wadd(pr_t0, vt_build_ms), z);
    }
    if imp_bp_on == 1 && imp_b_deadline == 0 {
        imp_b_deadline = 0xffffffffffffffff;   // never reached: a stream ticks in the deadline check (node/import.tl imp_b_clock)
    }
    imp_b_maxtx = vt_build_maxtx;
    imp_b_root_us = 0;
    let tx0 = pr_exec_t0();
    let us0 = imp_now_us();
    imp_wm_hand(mem_sl(pr_bufm(), PR_CAP, 0, len), len);       // TL_WARM_BUILD: on the persistent workers
    e = imp_execute(0); pb_built(e);   // the rest of a block parts stream (node/pr_bp.tl)
    imp_wm_done();
    pr_us_exec = wadd(pr_us_exec, wsub(wsub(imp_now_us(), us0), imp_b_root_us));
    pr_ms_exec = wadd(pr_ms_exec, pr_build_took(tx0));
    pr_stg[PR_G_ROOT] = wadd(pr_stg[PR_G_ROOT], imp_b_root_us);
    imp_build = 0;
    imp_b_skip = 0;
    imp_b_deadline = 0;
    imp_b_maxtx = 0;
    if e != 0 {
        return e;
    }
    mem_copy(bufaddr(pr_sr), imp_root, 32);
    mem_copy(bufaddr(pr_rr), imp_b_rroot, 32);
    mem_copy(bufaddr(pr_bl), imp_bloom, 256);
    pr_gas = imp_b_gas;
    if imp_n_skip > 0 {
        let sk = imp_skip_m();
        let j = 0;
        let k = 0;
        while k < pr_nsel && k < PR_MAXTX fuel PR_MAXTX {
            let s = pr_sel[k];
            if load8(sk + k) == 1 {
                if k < imp_b_cut && s < MP_N {
                    pr_strike(s);
                    pr_out[s] = pr_pid;
                    pr_skipped = wadd(pr_skipped, 1);
                    vt_n_build_skip = wadd(vt_n_build_skip, 1);
                } else {
                    vt_n_build_cut = wadd(vt_n_build_cut, 1);
                }
            } else if j < PR_MAXTX {
                pr_sel[j] = s;
                j = j + 1;
            }
            k = k + 1;
        }
        pr_nsel = j;
    }
    if imp_b_defer == 1 {
        mem_copy(bufaddr(pr_txroot), bufaddr(pr_eroot), 32);   // the sealer's (pr_dk)
        return 0;
    }
    return pr_root(ts, view);
}

// A build left entry s out: strike it (mp_strike) only when it ran at its
// sender's nonce, so its own failure left it out. One above that nonce
// failed because a transaction before it did not run here (left out, cut,
// or in another lane or block still in flight) and runs once that one
// lands: struck, a burst of those dropped a sender's next nonces from the
// pool and held every later one of its transactions back for good. The
// nonce is the parent's as this selection read it, else the state's now.
// The only strike of the build paths (@grant(strike); mempool.tl
// mp_strike is @effect(strike)): a skip loop calling mp_strike itself is
// error 90 (bugrev/strike_later_573).
@grant(strike) @pre(s < MP_N) fn pr_strike(s: u64) -> u64 {
    let e1 = pr_eln[s];
    if e1 != 0 {
        let l = e1 - 1;
        if l != PR_LOOSE && l < PR_LMAX {
            let st = MP_NONE;
            if pr_lbid[l] == pr_bid {
                st = pr_lst[l];
            } else {
                let k = pr_lkey_at(l);
                if load64(k + 24) == PrNonce.Acct {
                    @ignore("an unreadable nonce leaves st at its default") if tp_if_account(k, bufaddr(pr_acct), mem_sl(bufaddr(pr_acct), 64, 32, 32)) == IfRes.Ok {
                        st = if_nonce;
                    }
                } else {
                    hd_nonce_slot(bufaddr(pr_k), k, k + 32);
                    @ignore("an unreadable nonce leaves st at its default") if hd_a_nonce != 0 && tp_if_sload(pr_anon(), bufaddr(pr_k), bufaddr(pr_v)) == IfRes.Ok && hd_iszero(bufaddr(pr_v), 24) == 1 {
                        st = hd_be64(bufaddr(pr_v));
                    }
                }
            }
            if st != MP_NONE && pr_non[s] > st {
                vt_n_build_early = wadd(vt_n_build_early, 1);
                return 0;
            }
        }
    }
    return mp_strike(s);
}

// The fallback: executes the block of pr_sel in build mode until it
// imports, leaving out each transaction that does not, each time executing
// again. 0 with the roots in pr_*, else the import code (the state rewound).
@ensures(pr_gas == imp_b_gas when result == 0)
@after(pr_fee_own) @effect(build) @grant(decode) fn pr_build_retry(ts: Millis, view: View, n: u64) -> u64 {
    let tries = 0;
    while tries < PR_FUEL fuel PR_FUEL {
        let e = pr_root(ts, view);
        if e == 0 {
            let len = pr_block(ts, view, bufaddr(pr_zero), bufaddr(pr_eroot), bufaddr(pr_eroot), bufaddr(pr_zero), 0);
            e = vt_decode(pr_buf, len);
        }
        if e == 0 {
            pr_hints();
            imp_build = 1;
            e = imp_execute(0);
            imp_build = 0;
        }
        if e == 0 {
            mem_copy(bufaddr(pr_sr), imp_root, 32);
            mem_copy(bufaddr(pr_rr), imp_b_rroot, 32);
            mem_copy(bufaddr(pr_bl), imp_bloom, 256);
            pr_gas = imp_b_gas;
            return 0;
        }
        if pr_nsel == 0 {
            vt_rewind();
            return e;
        }
        // strike it and select again without it (an entry at the same
        // nonce of the same sender, left out for it, is taken now)
        let again = 0;
        let bt = imp_bad_tx;
        let s = MP_N;
        if bt < pr_nsel && bt < PR_MAXTX {
            s = pr_sel[bt];
        }
        if s < MP_N && tries < PR_TRIES {
            pr_strike(s);
            pr_out[s] = pr_pid;
            vt_n_build_retry = wadd(vt_n_build_retry, 1);
            again = 1;
        } else {
            pr_nsel = 0;
            vt_n_build_empty = wadd(vt_n_build_empty, 1);
        }
        tries = tries + 1;
        let ae = pr_reapply(n);
        if ae != 0 {
            return ae;
        }
        if again == 1 {
            pr_select(ts, view);
        }
    }
    vt_rewind();
    return ImpErr.UnavCap;
}

// Seals the block built (pr_sel, roots in pr_*): 1 valid (digest at out),
// else 0 with vt_propose_code set. An execution that struck no transaction
// executed exactly the sealed block on the parent, so its roots are the
// block's: with the header and body checks it is kept verified (and, on
// the full state, the open block becomes its overlay), and vt_node_verify
// of it checks the consensus context only. Else it is verified as a
// peer's.
@after(pr_fee_own) @effect(build) @grant(decode) @span(parent, 32, out, 32) fn pr_seal(parent: u64, ts: Millis, view: View, out: u64) -> u64 {
    let len = pr_block(ts, view, bufaddr(pr_sr), bufaddr(pr_txroot), bufaddr(pr_rr), bufaddr(pr_bl), pr_gas);
    // imp_body checks the body only when its transactions root is not
    // pr_root's of exactly these bytes (pr_rt_same; the sealer's
    // pr_body_ok) and the seal is not deferred. Without that check nothing
    // here reads a transaction, which pr_build decoded whole from the same
    // bytes: the header alone is decoded, the transactions kept as their
    // bytes (node/codec.tl dec_lazy, as node/pipe.tl's seals). A block not
    // kept verified here is decoded whole below, as a peer's.
    let body = imp_b_defer == 0 && pr_body_ok == 0 && pr_rt_same() == 0;
    let de0 = 1;
    if pr_skipped == 0 && vt_self_check == 0 {
        let dl = dec_lazy;
        if dl == 0 && body == 0 {
            dec_lazy = 1;
        }
        de0 = vt_decode(pr_buf, len);
        dec_lazy = dl;
    }
    if de0 == 0 {
        let hdr = fld(0, 0);
        let e = imp_header_alone(hdr);
        if e == 0 && imp_have_parent == 1 {
            e = imp_header_parent(hdr);
        }
        if e == 0 && body == 1 {
            e = imp_body(0);     // (else its transactions root is pr_root's)
        }
        if e == 0 {
            pr_hx_seal(out, imp_env(bufaddr(pr_hx_k), 10, 1));   // its digest at out, its hashes kept: node/pr_hx.tl
            let num = imp_u(hdr, I_NUMBER);
            let ms = imp_ms(hdr);
            vt_node_keep(out, pr_buf, len, num, ms, vtx_po(fld(imp_inner(hdr), I_PARENT)));
            let s = vt_find(out);
            if s < VT_N && mem_eq(bufaddr(vt_par) + s * 32, parent, 32) == 1 {
                // its parent record from the header just decoded (no blob
                // gas: pr_block writes both blob fields 0), as xe's seal
                // keeps it (xe/xe_pipe.tl): neither the next proposal on it
                // nor its finalization (vt_parent_at) decodes it again
                pr_ad_gl = imp_u(hdr, I_GAS_LIMIT);
                pr_ad_gu = imp_u(hdr, I_GAS_USED);
                pr_ad_bf = imp_u(hdr, I_BASE_FEE);
                mem_copy(bufaddr(pr_ad_dig), out, 32);
                vt_ad_built(out, bufaddr(pr_sr), num, ms, pr_ad_gl, pr_ad_gu, pr_ad_bf);
                if vt_st[s] != VtSt.Valid && ovl_on() == 1 {
                    vtx_ovl_seal(out);
                }
                // its receipts are the build's, whose roots it seals
                if imp_exec_reached == 2 && imp_b_defer == 0 {
                    vt_rx_save(out, 3);
                }
                vt_mark_ok(s);
                vt_code[s] = 0;
                vt_n_self = wadd(vt_n_self, 1);
                // the state back at the tip by the tip's kept record, no
                // decode of the tip (the forked child's state ends with it)
                if pr_fx_kid == 0 { vt_rewind_rec(); }
                return 1;
            }
        }
    }
    vt_rewind();
    let de = vt_decode(pr_buf, len);
    if de != 0 {
        vt_propose_code = de;
        return 0;
    }
    mem_copy(out, bufaddr(imp_hash), 32);
    vt_node_block(out, pr_buf, len);
    let save = vt_ctx_on;
    vt_ctx_on = 0;
    let v = vt_node_verify(parent, out);
    vt_ctx_on = save;
    if v != 1 {
        vt_propose_code = vt_last_code;
        return 0;
    }
    return 1;
}

// pr_seal, its time added to PR_G_SEAL.
@after(pr_fee_own) @effect(build) @span(parent, 32, out, 32) fn pr_seal_t(parent: u64, ts: Millis, view: View, out: u64) -> u64 {
    let t = imp_now_us();
    let v = pr_seal(parent, ts, view, out);
    pr_stg[PR_G_SEAL] = wadd(pr_stg[PR_G_SEAL], wsub(imp_now_us(), t));
    return v;
}

@total fn pr_fail(code: u64) -> u64 {
    vt_rewind();
    vt_propose_code = code;
    vt_n_propose_fail = wadd(vt_n_propose_fail, 1);
    pr_ms = wsub(imp_now_ms(), pr_t0);
    return 0;
}

// State and parent record at parent: the tip, or a verified candidate
// with its unfinalized ancestors applied. The number of those ancestors,
// else VT_NONE with vt_propose_code set (the state rewound).
// vt_fee_recipient on first use (pr_init and node/val_glue.tl nd_warm make
// it at startup).
@total fn pr_fee_buf() -> u64 {
    if vt_fee_recipient == 0 {
        vt_fee_recipient = nd_alloc(32);
    }
    return 0;
}

@span(parent, 32) fn pr_at_parent(parent: u64, ts_ms: Millis) -> u64 {
    let n = 0;
    let c = 0;
    if vt_have_tip == 0 || mem_eq(parent, bufaddr(vt_tip), 32) == 0 {
        let s = vt_find(parent);
        if s >= VT_N {
            c = PrNoBlock.NoParent;
        } else if vt_st[s] != VtSt.Valid {
            // a parent that arrived after its view (fetched, or a block
            // the voter never asked about): verify it and its ancestors
            let save = vt_ctx_on;
            vt_ctx_on = 0;
            let pv = vt_node_verify(bufaddr(vt_par) + s * 32, parent);
            vt_ctx_on = save;
            s = vt_find(parent);
            if pv != 1 || s >= VT_N || vt_st[s] != VtSt.Valid {
                c = PrNoBlock.Unverified;
                if pv == 0 {
                    c = PrNoBlock.Invalid;
                }
            }
        }
        if c == 0 {
            n = vt_path(s);
            if n == VT_NONE || n == VT_DEPTH + VtSt.Invalid {
                c = PrNoBlock.NoPath;
            }
        }
    }
    if c == 0 {
        c = pr_reapply(n);
    }
    // the block at ts_ms on this parent: its beneficiary (from T14)
    pr_fee_own(ts_ms, c == 0);
    if c != 0 {
        vt_rewind();
        vt_propose_code = c;
        return VT_NONE;
    }
    return n;
}

// The beneficiary of a block at ts_ms on the parent pr_at_parent just set
// up, from T14: the fee recipient ValidatorConfigV2 holds in the parent
// state for the proposer key the header names (vt_ctx_leader), as
// crates/payload/builder maybe_override_fee_recipient sets the builder's
// beneficiary, into vt_fee_recipient (the executor then refuses any other: node/import.tl
// imp_benef_check). A proposer with none keeps vt_fee_recipient; its block
// is refused like the Rust builder's. Before T14, or with a zero proposer
// key (no consensus: drivers/node_voter.tl's --dev chain), the beneficiary
// stays the caller's. pr_at_parent calls it on every path (ok 0:
// the parent was not set up, nothing to do), so a build that set up its
// parent has resolved its beneficiary, and the header writers (pr_block,
// xe_pipe.tl xpp_header) are @after(pr_fee_own): 132 at a call no
// resolution precedes. 0 set, before T14 or not ok, else dkg_fee_recipient's code.
fn pr_fee_own(ts_ms: u64, ok: u64) -> u64 {
    if ok == 0 {
        return 0;
    }
    let ts = ts_ms;
    if ts <= imp_p_ms {
        ts = wadd(imp_p_ms, 1);
    }
    if hf_before(imp_hf_at(ts / 1000), Hardfork.T14) {
        return 0;
    }
    // no proposer key (a driver without consensus, such as a --dev chain's
    // replay): no context to resolve, as the Rust builder without one
    if hd_iszero(bufaddr(vt_ctx_leader), 32) == 1 {
        return 0;
    }
    pr_fee_buf();
    let r = dkg_fee_recipient(wadd(imp_p_number, 1), bufaddr(vt_ctx_leader), mem_sl(bufaddr(pr_fr), 32, 0, 20));
    if r != 0 {
        vt_n_fee_none = wadd(vt_n_fee_none, 1);
        return r;
    }
    mem_copy(vt_fee_recipient, bufaddr(pr_fr), 20);
    vt_n_fee_own = wadd(vt_n_fee_own, 1);
    return 0;
}

// The offline builder's proposer key (drivers/node_build.tl, no consensus):
// from T14 at its first block's timestamp ts_ms a block must name a
// registered proposer (node/import.tl imp_benef_check), so the builder
// proposes as ValidatorConfigV2's first record (vt_ctx_leader, read at the
// state the caller set up: its genesis), and pr_fee_own then gives each
// block that record's fee recipient. Before T14 the key stays zero.
fn pr_lead_first(ts_ms: u64) -> u64 {
    if hf_before(imp_hf_at(ts_ms / 1000), Hardfork.T14) {
        return 0;
    }
    if dkg_first_key(bufaddr(vt_ctx_leader)) != 0 {
        hd_zero(bufaddr(vt_ctx_leader), 32);
        return 1;
    }
    return 0;
}

// A block build as a session (tl0c/session.tl, docs/TYPESTATE.md): the
// selection pr_begin makes (a Selected, 0 when it failed) is executed and
// sealed by pr_end exactly once, and only once checked non-zero, so no
// build seals a failed or previous selection, and none is left half done.
// val_glue adds its wrappers as the same steps. The execution and the seal
// themselves (pr_build, pr_build_retry, pr_seal, pr_seal_t) are
// @effect(build): granted to the steps that take a Selected (pr_end,
// pipe.tl pp_xbuild), the pipeline's provisional seal (pp_xseal, from a
// BlockPipe Executed) and the offline builder's pipelined executor and
// sealer (pr_pipe_build, node_build's nbk_sealer), which execute a
// selection made elsewhere, so no other path executes or seals a block.
session Build {
    -> Selected by pr_begin;
    Selected -> by pr_end;
}

// The first half of vt_node_propose: the state at parent and the selection
// (pr_sel, pr_nsel; pr_b_ts the header timestamp). 1, else 0 (pr_fail).
// val_glue sends the selection to tempolang peers between the halves.
@span(parent, 32) fn pr_begin(parent: u64, view: View, ts_ms: Millis) -> Selected {
    vt_init();
    pr_init();
    pr_t0 = imp_now_ms();
    vt_n_propose = wadd(vt_n_propose, 1);
    pr_pre = 0;
    pr_stg0();
    let n = pr_at_parent(parent, ts_ms);
    if n == VT_NONE {
        return pr_fail(vt_propose_code);
    }
    let ts = ts_ms;
    if ts <= imp_p_ms {
        ts = wadd(imp_p_ms, 1);
    }
    // The transactions (the ancestors just applied dropped the ones they
    // include), then execute to learn the roots, and seal them in.
    pr_pid = wadd(pr_pid, 1);
    pr_nanc = n;
    pr_ms_exec = 0;
    pr_us_exec = 0;
    pr_select(ts, view);
    pr_ms_sel = wsub(imp_now_ms(), pr_t0);
    pr_b_ts = ts;
    pr_b_n = n;
    return 1;
}

// A block built now (vt_node_propose first takes a speculative one).
fn pr_propose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    let b = pr_begin(parent, view, ts_ms);
    if b == 0 {
        return 0;
    }
    return pr_end(b, parent, view, out);
}

// Pipelined building (drivers/node_build.tl PIPE=1): one process selects
// while another executes. pr_pipe_select picks the next block on the
// committed state while the blocks selected before it are still being
// built elsewhere: their entries stay in the mempool, marked in flight
// (pr_fly), and their lanes' nonces are read past them, so the selection
// takes each sender's next nonces; the caller clears the marks when it
// learns what those blocks included. Nothing is dropped as stale meanwhile
// (pr_nanc 1). The number selected (pr_sel), each marked in flight.
fn pr_pipe_select(ts_ms: Millis, view: View) -> u64 {
    vt_init();
    pr_init();
    pr_t0 = imp_now_ms();
    pr_stg0();
    pr_pid = wadd(pr_pid, 1);
    pr_nanc = 1;
    pr_pon = 1;
    pr_select(ts_ms, view);
    pr_pon = 0;
    pr_nanc = 0;
    let k = 0;
    while k < pr_nsel && k < PR_MAXTX fuel PR_MAXTX {
        let s = pr_sel[k];
        if s < MP_N {
            pr_fly[s] = 1;
        }
        k = k + 1;
    }
    return pr_nsel;
}

// Deferred sealing (drivers/node_build.tl SEAL=1): pr_dk, a page shared
// with the sealer process, which computes each block's roots and real
// digest from its write set; word 1 (offset 8) the number of the last block
// it sealed, from offset PR_DK_H the real digest of block b at
// PR_DK_H + 32 (b % 256). The executor builds with imp_b_defer 1
// (node/import.tl): before a block, pr_dk_sync puts the real hashes sealed
// since into the BLOCKHASH ring and gives the build its parent's when
// known (imp_b_preal); after the build, pr_dk_fix waits for the parent to
// be sealed and, when the build ran before that, writes its real hash
// over the provisional one the EIP-2935 system write left in the history
// contract, so the write set the sealer applies carries the real one.
const PR_DK_H = 4096;
const PR_DK_SZ = 12288;            // PR_DK_H + 32 * 256: the bytes of it read here
var pr_dk: u64;
var pr_body_ok: u64;               // the sealer: pr_root just computed the transactions root of these transactions (pr_seal skips imp_body)
var pr_dk_bh: u64;                 // the last block whose real hash is in the ring
var pr_dk_wus: u64;                // time spent waiting for the sealer (us)
var pr_dk_buf: [u8; 96];           // history address, slot, value
var pr_dk_pid: u64;                // the sealer's process (0: not a child of this one)
var pr_dk_gone: u64;               // 1: the sealer exited before the run ended (a crash)
const PR_E_SEALER = 99;            // vt_propose_code: the sealer is gone or could not seal a block

// 1 when the sealer cannot give the parent's real hash: it failed to seal a
// block (word 4, offset 32), or it exited before the executor was done
// (wait4 WNOHANG; a clean exit sets word 3 first).
// pr_dk: 0, or the PR_DK_MAP-byte page shared with the sealer that
// drivers/node_build.tl maps with pr_dk_open (the driver's NBK_HDR +
// NBP_D * IMP_RQ_CAP bytes: its header, then each pending block's write
// set); pr_dkm halts on 0.
const PR_DK_MAP = 1073758208;
fn pr_dk_open() -> u64 { pr_dk = nd_mmap_shared(PR_DK_MAP); nd_pool_note(pr_dk, PR_DK_MAP, ND_P_PR_DK); return pr_dk; }
@span(return, PR_DK_SZ) fn pr_dkm() -> u64 { if pr_dk == 0 { exit(95); } return mem_sl(pr_dk, PR_DK_MAP, 0, PR_DK_SZ); }

fn pr_dk_dead() -> u64 {
    let d = pr_dkm();
    if load64(d + 32) != 0 {
        return 1;
    }
    if pr_dk_gone == 0 && pr_dk_pid != 0 && load64(d + 24) == 0 {
        if syscall6(61, pr_dk_pid, bufaddr(pr_fx_wst), 1, 0, 0, 0) == pr_dk_pid {
            pr_dk_gone = 1;
        }
    }
    return pr_dk_gone;
}

fn pr_dk_sync() -> u64 {
    let d = pr_dkm();
    let s = load64(d + 8);
    let c = 0;
    while pr_dk_bh < s && c < 1000000 fuel 1000000 {
        c = c + 1;
        pr_dk_bh = wadd(pr_dk_bh, 1);
        if_bh_put(pr_dk_bh, mem_sl(d, PR_DK_SZ, PR_DK_H + 32 * (pr_dk_bh % 256), 32));
    }
    if pr_dk_bh < s { rt_fatal(97); return 0; }
    let num = wadd(imp_p_number, 1);
    imp_b_preal = 0;
    if wadd(s, 1) >= num {
        imp_b_preal = mem_sl(d, PR_DK_SZ, PR_DK_H + 32 * (wsub(num, 1) % 256), 32);
    }
    return 0;
}

fn pr_dk_fix() -> u64 {
    let d = pr_dkm();
    if load64(d + 32) != 0 {
        return 1;
    }
    if imp_b_preal != 0 {
        return 0;
    }
    let p = imp_p_number;              // the parent's (the block is p + 1)
    let a = bufaddr(pr_dk_buf);
    let k = mem_sl(a, 96, 32, 32);
    let v = mem_sl(a, 96, 64, 32);
    let t0 = imp_now_us();
    while load64(d + 8) < p fuel 18446744073709551615 {
        if pr_dk_dead() == 1 {
            pr_dk_wus = wadd(pr_dk_wus, wsub(imp_now_us(), t0));
            return 1;
        }
        rcw_nap(20000);
    }
    pr_dk_wus = wadd(pr_dk_wus, wsub(imp_now_us(), t0));
    hd_zero(a, 96);
    // 0x0000F90827F1C53a10cb7A02335B175320002935, slot p % 8191
    store64(a, 0x3ac5f12708f90000);
    store64(a + 8, 0x53175b33027acb10);
    store64(a + 12, 0x3529002053175b33);
    let x = p % 8191;
    store8(k + 30, x >> 8);
    store8(k + 31, x & 255);
    let real = mem_sl(d, PR_DK_SZ, PR_DK_H + 32 * (p % 256), 32);
    @ignore("the slot is rewritten only when read and equal to the placeholder") if tp_if_sload(a, k, v) == IfRes.Ok && mem_eq(v, imp_p_hash_m(), 32) == 1 {
        tp_if_sstore(a, k, real);
    }
    pr_dk_sync();
    return 0;
}

// The executing side: the block of pr_sel (the caller filled those
// mempool slots' bytes and senders, pr_hs 1) built on parent and sealed as
// pr_end seals its selection, without selecting. 1 with the digest
// at out, else 0 (vt_propose_code set).
@grant(build) @span(parent, 32, out, 32) fn pr_pipe_build(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    vt_init();
    pr_init();
    pr_t0 = imp_now_ms();
    pr_stg0();
    vt_n_propose = wadd(vt_n_propose, 1);
    let keep = pr_nsel;
    let n = pr_at_parent(parent, ts_ms);
    if n == VT_NONE {
        return pr_fail(vt_propose_code);
    }
    let ts = ts_ms;
    if ts <= imp_p_ms {
        ts = wadd(imp_p_ms, 1);
    }
    pr_nsel = keep;
    pr_pid = wadd(pr_pid, 1);
    pr_nanc = n;
    pr_ms_exec = 0;
    pr_us_exec = 0;
    pr_b_ts = ts;
    pr_b_n = n;
    if pr_dk != 0 {
        pr_dk_sync();
    }
    let bms = vt_build_ms;
    vt_build_ms = 0;
    let e = pr_build(ts, view);
    vt_build_ms = bms;
    if e != 0 {
        return pr_fail(e);
    }
    if pr_dk != 0 && pr_dk_fix() != 0 {
        return pr_fail(PR_E_SEALER);
    }
    if pr_seal_t(parent, ts, view, out) != 1 {
        return pr_fail(vt_propose_code);
    }
    if pr_dk != 0 {
        state_dirty_drop();
    }
    vt_propose_code = 0;
    pr_ntx();
    pr_ms = wsub(imp_now_ms(), pr_t0);
    return 1;
}

// 1 when executing the block again, as long as the last pr_build's
// execution took, ends before that build's deadline (or it had none).
// Past it, imp_execute would run one transaction and cut the rest, so a
// block that struck a transaction is sealed as built instead: on the
// 10 GiB real-state load such re-executions sealed one-transaction blocks
// after a whole block's execution (docs/REAL_STATE.md, the retry cut).
@total fn pr_retry_fits() -> u64 {
    if pr_b_dl == 0 || wadd(imp_now_ms(), pr_b_xms) < pr_b_dl {
        return 1;
    }
    return 0;
}

// pr_build's execution, begun at t0 (imp_now_ms), ended: its ms, kept with
// the deadline it ran under (imp_b_deadline) for pr_retry_fits.
// The build execution's start (pr_build): the clock (ms), the instruction
// counter (pr_build_took takes its difference, the roots' apart).
@total fn pr_exec_t0() -> Millis {
    imp_b_root_ins = 0;
    pr_ins_x0 = imp_ins_now();
    return imp_now_ms();
}

@total fn pr_build_took(t0: u64) -> u64 {
    pr_ins_exec = wsub(wsub(imp_ins_now(), pr_ins_x0), imp_b_root_ins);
    pr_b_dl = imp_b_deadline;
    pr_b_xms = wsub(imp_now_ms(), t0);
    return pr_b_xms;
}

// The second half: execute the selection, seal it (digest at out). 1, else 0.
@after(pr_fee_own) @grant(build) @span(parent, 32, out, 32) fn pr_end(b: Selected, parent: u64, view: View, out: u64) -> u64 {
    let ts = pr_b_ts;
    pb_open(view, ts); let e = pr_build(ts, view);   // TL_BP=1: its parts go out as it executes (node/pr_bp.tl)
    // A struck tx may have held back another at its nonce (a replacement):
    // select again without it, and execute again only when that changes
    // the block and the execution still fits (pr_retry_fits).
    let rounds = 0;
    while e == 0 && pr_skipped > 0 && rounds < PR_ROUNDS && pr_retry_fits() == 1 fuel PR_ROUNDS {
        rounds = rounds + 1;
        let n2 = pr_nsel;
        let i = 0;
        while i < n2 && i < PR_MAXTX fuel PR_MAXTX {
            pr_sel2[i] = pr_sel[i];
            i = i + 1;
        }
        let ae = pr_reapply(pr_b_n);
        if ae != 0 {
            pb_abort(); return pr_fail(ae);
        }
        pr_select(ts, view);
        let same = pr_nsel == n2;
        i = 0;
        while same && i < n2 && i < PR_MAXTX fuel PR_MAXTX {
            if pr_sel[i] != pr_sel2[i] {
                same = 0;
            }
            i = i + 1;
        }
        if same {
            break;
        }
        vt_n_build_retry = wadd(vt_n_build_retry, 1);
        pb_again(view, ts); e = pr_build(ts, view);   // executed again: its parts too
    }
    let v = 0;
    if e == 0 {
        v = pr_seal_t(parent, ts, view, out);
    }
    if e != 0 || (v != 1 && pr_skipped > 0) {
        // built again by re-execution
        vt_n_build_fallback = wadd(vt_n_build_fallback, 1); pb_abort();
        let ae = pr_reapply(pr_b_n);
        if ae != 0 {
            return pr_fail(ae);
        }
        pr_strict = 1;
        pr_select(ts, view);
        e = pr_build_retry(ts, view, pr_b_n);
        pr_strict = 0;
        if e != 0 {
            return pr_fail(e);
        }
        v = pr_seal_t(parent, ts, view, out);
    }
    if v != 1 {
        pb_abort(); return pr_fail(vt_propose_code);
    }
    vt_propose_code = 0; pb_close(out);   // the parts' final part: the sealed block, if it is what went out
    pr_ntx();
    pr_ms = wsub(imp_now_ms(), pr_t0);
    if pr_ms > vt_build_ms_max {
        vt_build_ms_max = pr_ms;
    }
    if pr_nsel > 0 && (pr_nsel >= PR_EST_MIN || (pr_selcap > 0 && pr_selcap < PR_COLD && pr_nsel * 8 >= pr_selcap * 7)) {
        let xs = wmul(pr_ms_exec, 1000000) / pr_nsel;
        let zs = 0;
        if pr_ms > wadd(pr_ms_sel, pr_ms_exec) {
            zs = wmul(wsub(wsub(pr_ms, pr_ms_sel), pr_ms_exec), 1000000) / pr_nsel;
        }
        if pr_xns == 0 {
            pr_xns = xs;
            pr_zns = zs;
        } else {
            pr_xns = wadd(wmul(pr_xns, 3), xs) / 4;
            pr_zns = wadd(wmul(pr_zns, 3), zs) / 4;
        }
    }
    return 1;
}

// Speculative build (pr_sp_build): the leader of a view is known only once the
// previous view's notarization recovers its seed, and a build then takes
// its selection and execution (230 ms at 6,000 tx/s) before the proposal
// leaves. So once this validator has verified the block of view v, the
// glue builds, between messages, the block it would propose at view v + 1
// on it (consensus context: the same epoch, parent view v, this
// validator's key); vt_node_propose returns that block when asked for exactly
// that parent, view and context, else builds as before. A block not
// proposed stays an unreferenced verified candidate, dropped with its
// view's siblings at finalization.
const PR_SP_AGE_MS = 1500;         // a speculative block older than this is built again
var pr_sp_ok: u64;                 // 1: pr_sp_dig holds a speculative block
var pr_sp_par: [u8; 32];
var pr_sp_dig: [u8; 32];
var pr_sp_view: View;
var pr_sp_epoch: Epoch;
var pr_sp_pview: u64;
var pr_sp_ts: Millis;
var pr_sp_ms: Millis;
var pr_sp_sel: u64;
var pr_sp_exec: u64;
var pr_sp_nsel: u64;
var pr_sp_cap: u64;
var vt_n_spec_built: u64;          // speculative blocks built
var vt_n_spec_used: u64;           // ... of them proposed
// The parent record pr_seal kept for the block it sealed last (vt_ad_built):
// its digest and the header's gas limit, gas used and base fee (the state
// root is pr_sr), for a forked child to hand to the validator (pr_fx_child,
// header 368).
var pr_ad_dig: [u8; 32];
var pr_ad_gl: Gas;
var pr_ad_gu: Gas;
var pr_ad_bf: GasPrice;

// The block this validator would propose at view on parent (the glue set
// the consensus context): kept for vt_node_propose. 1 built, else 0.
@span(parent, 32) fn pr_sp_build(parent: u64, view: View, ts_ms: Millis) -> u64 {
    pr_sp_ok = 0;
    pb_sp_begin(view);               // TL_BP=1: its parts go out when we lead view (node/pr_bp.tl)
    let r = pr_propose(parent, view, ts_ms, bufaddr(pr_sp_dig));
    vt_n_propose = wsub(vt_n_propose, 1);     // counted when proposed
    if r != 1 || vt_extra_n != 0 {
        pb_sp_end(0);
        return 0;
    }
    pb_sp_end(1);
    mem_copy(bufaddr(pr_sp_par), parent, 32);
    pr_sp_view = view;
    pr_sp_epoch = vt_ctx_epoch;
    pr_sp_pview = vt_ctx_pview;
    pr_sp_ts = ts_ms;
    pr_sp_ms = pr_ms;
    pr_sp_sel = pr_ms_sel;
    pr_sp_exec = pr_ms_exec;
    pr_sp_nsel = pr_nsel;
    pr_sp_cap = pr_selcap;
    let g = 0;
    while g < PR_G_N fuel PR_G_N {
        pr_sp_stg[g] = pr_stg[g];
        g = g + 1;
    }
    pr_sp_ok = 1;
    vt_n_spec_built = wadd(vt_n_spec_built, 1);
    // counted as proposed only once proposed
    if pr_nsel > 0 {
        vt_n_prop_tx = wsub(vt_n_prop_tx, pr_nsel);
        vt_n_prop_txblk = wsub(vt_n_prop_txblk, 1);
    }
    return 1;
}

// Forked speculative build (pr_fork): pr_sp_build runs between messages on
// the validator's one thread, so a 300 ms build there held back its votes
// and the verification of the next block for as long, on every validator
// and every view (the next view's leader is known only at notarization).
// pr_fork runs pr_propose in a forked child instead: the child builds on
// its copy of the state and leaves in a shared mapping the block's bytes
// and its overlay's write set (state_full ovl_dump); the validator keeps
// voting. vt_node_propose, asked for that parent, view and context, waits
// for the child if it is still building (it started at the parent's
// verification, so less is left than a build), stores the block and seals
// its overlay from the write set (ovl_load) without executing it. A new
// verified parent kills the child of the previous one. Mapping header: 0
// generation, 8 state (1 building, 2 done, 3 failed), 16 block length, 24
// write set length, 32 view, 40 parent view, 48 epoch, 56 timestamp, 64
// build ms, 72 selection ms, 80 execution ms, 88 transactions, 96 cap, 104
// parent digest, 136 block digest, 168 blocks the child ran with TL_PAR
// workers, 176 records it replayed, 184 txs it ran itself, 192 / 200 /
// 208 its pr_xns / pr_zns / pr_mns after its build (the child's measures
// would die with it: pr_fx_est keeps them, so the selection cap fits what
// the children's parallel builds take, not the last inline build), 216
// its pr_stg (PR_FX_STG), 320 / 328 the block's number and header ms
// (vt_node_keep: the block stored without decoding it again), 368 1 when
// 376 / 384 / 392 / 400 hold its header's gas limit, gas used, base fee
// and state root (32) from its seal (vt_ad_built: its parent record, so its
// finalization decodes nothing), 432 the end of its write set and
// receipts past PR_FX_HDR + PR_FX_RAW (the next child pre-faults that much);
// the block at PR_FX_HDR, the write set at PR_FX_HDR + PR_FX_RAW.
const PR_FX_SZ = 125829120;
const PR_FX_HDR = 4096;
const PR_FX_RAW = 33554432;
const PR_FX_WAIT_MS = 200;         // past the build deadline, the child is not waited for
const PR_FX_STG = 216;             // header: the child's pr_stg (PR_G_N words)
const PR_FX_RX = 296;              // header: where the child's receipts are (0: none): count, log bytes, number, senders, kept, logs
var pr_fx: u64;                    // the shared mapping, 0 none (pr_fx_init: nd_region(PR_FX_SZ, 1), its only assignment)
@span(return, PR_FX_SZ) fn pr_fxm() -> u64 { if pr_fx == 0 { exit(95); } return pr_fx; }
var pr_fx_eb: u64;                 // the last taken child's block bytes (pr_fx_child pre-faults that much)
var pr_fx_ee: u64;                 // and its write set's and receipts' end past PR_FX_HDR + PR_FX_RAW (header 432)

// The mapping at startup (node/val_glue.tl, before any fork), mapped and
// pre-faulted once (node/hex.tl nd_region): pr_fork maps nothing and the
// validator's reads of a child's block, write set and receipts take no
// first-touch fault. 0 when the mapping failed (pr_fork then builds in this
// process, as pr_sp_build).
fn pr_fx_init() -> u64 {
    if pr_fx == 0 {
        pr_fx = nd_region(PR_FX_SZ, 1);
        nd_pool_note(pr_fx, PR_FX_SZ, ND_P_PR_FX);
    }
    return pr_fx;
}
var pr_ppid: u64;                  // the validator's pid: rcw workers and the build child die with it
// The build child (pr_fork's) waits in pr_fx_pid[0] (node/import.tl)
// from its fork until pr_fx_reap takes it out, and that token must end:
// killed and reaped (pr_fx_end), or, a child that finished (it wrote its
// state word and exits on its own, writing nothing more), parked again in
// slot 1.. until a wait4 that does not block finds it gone (pr_fx_zpoll:
// pr_fx_reaped). The reap of a finished child waited for its memory's
// teardown, ~38 ms of every taken build on m4-metal-large before the
// leader broadcast the block. Only pr_fx_park, pr_fx_zpark and
// pr_fx_unpark store into the slots (122), so a slot cannot be cleared or
// overwritten while a child still builds into pr_fx; a fork whose child is
// neither parked nor ended is 124. outlives (import.tl's half): an exit of
// code that reaches the slots goes through px_exit, which ends in fx_exit,
// the slots' drain (124), so no child, building or finished, outlives the
// validator even without its death signal (docs/TYPESTATE.md, FxChild).
session FxChild {
    -> FxLive by pr_fx_spawn;
    FxLive -> by pr_fx_park;
    FxLive -> by pr_fx_zpark;
    FxLive -> by pr_fx_reaped;
}
var pr_fx_gen: u64;
var pr_fx_t0: u64;
var pr_fx_ts: [u8; 16];            // nanosleep's timespec
var vt_n_spec_forks: u64;          // children started
var vt_n_spec_waits: u64;          // proposals that waited for their child
var vt_n_spec_lost: u64;           // children that failed or were not waited for

// The finished child's work estimates (state 2 or 3: it wrote them before
// its state), each kept when it measured one.
fn pr_fx_est() -> u64 {
    if pr_fx == 0 {
        return 0;
    }
    let h = pr_fxm();
    if load64(h) != pr_fx_gen || load64(h + 8) == 1 {
        return 0;
    }
    // its waits on the workers' records, built or not (the stats line)
    imp_px_n1nap = wadd(imp_px_n1nap, load64(h + 344));
    imp_px_n1late = wadd(imp_px_n1late, load64(h + 352));
    imp_px_n1self = wadd(imp_px_n1self, load64(h + 360));
    if load64(h + 192) > 0 {
        pr_xns = load64(h + 192);
        pr_zns = load64(h + 200);
    }
    if load64(h + 208) > 0 {
        pr_mns = load64(h + 208);
    }
    return 1;
}

// Its state st (pr_fx_take's read: 2 built, 3 failed, after which the
// child exits on its own; 1 or 0 still building, or unread): a finished
// child is reaped later, off the proposal's path (pr_fx_zpoll; no free
// slot 1..: now, waiting); one still building is killed and reaped now.
fn pr_fx_reap(st: u64) -> u64 {
    pb_fx_gone();                                  // TL_BP=1: its stream sent, or aborted (node/pr_bp.tl)
    if pr_fx_pid[0] != 0 {
        pr_fx_est();
        imp_wm_done1(pr_fx_pid[0]);                // its warm build's workers stop
        let c = pr_fx_unpark(0);
        if c != 0 { if st < 2 || pr_fx_zfree() == 0 { pr_fx_end(c); } else { pr_fx_zpark(c); } }
    }
    return 0;
}

// A free slot 1.. of pr_fx_pid (the gone children reaped first), 0 none.
@total fn pr_fx_zfree() -> u64 {
    pr_fx_zpoll();
    let i = 1;
    while i < PR_FX_Z fuel PR_FX_Z {
        if pr_fx_pid[i] == 0 {
            return i;
        }
        i = i + 1;
    }
    return 0;
}

// 1 when the finished child in slot i (1..) is gone: a wait4 that does not
// block (WNOHANG) reaped it, or it is not ours.
@total fn pr_fx_zgone(i: u64) -> u64 {
    if i == 0 || i >= PR_FX_Z {
        return 0;
    }
    if syscall6(61, pr_fx_pid[i], bufaddr(pr_fx_wst), 1, 0, 0, 0) != 0 {
        return 1;
    }
    return 0;
}

// The finished children whose exit came: reaped.
@total fn pr_fx_zpoll() -> u64 {
    let i = 1;
    while i < PR_FX_Z fuel PR_FX_Z {
        if pr_fx_pid[i] != 0 && pr_fx_zgone(i) == 1 {
            let c = pr_fx_unpark(i);
            if c != 0 { pr_fx_reaped(c); }
        }
        i = i + 1;
    }
    return 0;
}

@halts("unreviewed") fn pr_fx_park(c: FxLive) -> u64 { pr_fx_pid[0] = c; pr_fx_opid = pr_ppid; return 0; }   // pr_fx_spawn set pr_ppid to this process
@total fn pr_fx_zpark(c: FxLive) -> u64 { pr_fx_pid[pr_fx_zslot() % PR_FX_Z] = c; return 0; }   // a free slot 1.. (pr_fx_reap checked one is free)
@total fn pr_fx_zslot() -> u64 { let i = pr_fx_zfree(); if i == 0 { return 1; } return i; }
// Finished child c, which a wait4 reaped (or which was not ours).
@total fn pr_fx_reaped(c: FxLive) -> u64 { return 0; }

// A built block's transactions in the counters.
@total fn pr_ntx() -> u64 {
    if pr_nsel > 0 {
        vt_n_prop_tx = wadd(vt_n_prop_tx, pr_nsel);
        vt_n_prop_txblk = wadd(vt_n_prop_txblk, 1);
    }
    return 0;
}

// The build's stage times (pr_stg) back to 0.
@total fn pr_stg0() -> u64 {
    let g = 0;
    while g < PR_G_N fuel PR_G_N {
        pr_stg[g] = 0;
        g = g + 1;
    }
    return 0;
}

// The child: builds and reports, then exits.
@run(report) fn pr_fx_child(parent: u64, view: View, ts_ms: Millis, armed: PdArmed) -> ! {
    pb_fx_kid();                                   // TL_BP=1: its stream into the mapping, never sent from here
    if imp_wm_box != 0 && imp_px_pool == 1 {
        imp_px_pub = 0;                            // TL_WARM_BUILD: the verifier's workers (node/vpx.tl), not its hands
    } else {
        imp_px_own();                              // TL_PAR: its own workers' mapping
    }
    ovl_mirror(0, 0, 0, 0, 0);                     // its seals are not the verifier's (node/vpx.tl)
    rcw_ro = 1; pr_fx_kid = 1;                     // the recovery ring's posts are the validator's; pr_seal leaves the state at the block
    rcw_own(); state_cow_own();                    // and its workers; its trie writes copy the paths it shares
    let h = pr_fxm();
    // the pages it writes, mapped in one call per range: a shared
    // mapping's page tables are not copied at fork (docs/ENGINE.md 10.10),
    // so each would be a fault here otherwise; the header and as much of
    // the block, the write set and the receipts as the last child wrote
    let eb = pr_fx_eb;
    if eb > PR_FX_RAW { eb = PR_FX_RAW; }
    let ee = pr_fx_ee;
    if ee > PR_FX_SZ - PR_FX_HDR - PR_FX_RAW { ee = PR_FX_SZ - PR_FX_HDR - PR_FX_RAW; }
    nd_prefault(mem_sl(h, PR_FX_SZ, 0, PR_FX_HDR), PR_FX_HDR, 0);
    nd_prefault(mem_sl(h, PR_FX_SZ, PR_FX_HDR, eb), eb, 0);
    nd_prefault(mem_sl(h, PR_FX_SZ, PR_FX_HDR + PR_FX_RAW, ee), ee, 0);
    let st = 3;
    let pb = imp_px_blocks;
    let pp = imp_px_rep;
    let pn = imp_px_run;
    let pz = imp_px_n1nap;
    let pl = imp_px_n1late;
    let ps = imp_px_n1self;
    let r = pr_propose(parent, view, ts_ms, h + 136);
    store64(h + 168, wsub(imp_px_blocks, pb));
    store64(h + 176, wsub(imp_px_rep, pp));
    store64(h + 184, wsub(imp_px_run, pn));
    store64(h + 344, wsub(imp_px_n1nap, pz));       // its waits on the workers' records (node/import.tl imp_px_exec)
    store64(h + 352, wsub(imp_px_n1late, pl));
    store64(h + 360, wsub(imp_px_n1self, ps));
    store64(h + 192, pr_xns);
    store64(h + 200, pr_zns);
    store64(h + 208, pr_mns);
    if r == 1 && vt_extra_n == 0 {
        let s = vt_find(h + 136);
        if s < VT_N && vt_st[s] == VtSt.Valid && vt_len[s] <= PR_FX_RAW {
            let w = ovl_dump(mem_sl(h, PR_FX_SZ, 136, 32), mem_sl(h, PR_FX_SZ, PR_FX_HDR + PR_FX_RAW, PR_FX_SZ - PR_FX_HDR - PR_FX_RAW), PR_FX_SZ - PR_FX_HDR - PR_FX_RAW);
            if w <= PR_FX_SZ - PR_FX_HDR - PR_FX_RAW {           // else none (it did not fit)
                mem_copy(h + PR_FX_HDR, vt_raw[s], vt_len[s]);
                store64(h + 16, vt_len[s]);
                store64(h + 320, vt_num[s]); store64(h + 328, vt_ms[s]);
                // its parent record (pr_seal's vt_ad_built), so the
                // validator's finalization of it decodes nothing
                store64(h + 368, 0);
                if mem_eq(bufaddr(pr_ad_dig), h + 136, 32) == 1 {
                    store64(h + 376, pr_ad_gl); store64(h + 384, pr_ad_gu); store64(h + 392, pr_ad_bf);
                    mem_copy(h + 400, bufaddr(pr_sr), 32);
                    store64(h + 368, 1);
                }
                store64(h + 24, w);
                store64(h + 64, pr_ms);
                store64(h + 72, pr_ms_sel);
                store64(h + 80, pr_ms_exec);
                store64(h + 88, pr_nsel);
                store64(h + 96, pr_selcap);
                let g = 0;
                while g < PR_G_N fuel PR_G_N {
                    mem_st64(h, PR_FX_SZ / 8, PR_FX_STG / 8 + g, pr_stg[g]);
                    g = g + 1;
                }
                st = 2;
                // its receipts (pr_seal's vt_rx_save) after the write set:
                // the validator keeps them for its RPC, so vt_fin_ovl
                // commits the block without executing it again for them
                let e = (w + 7) / 8 * 8;
                if vt_rx_put(h + 136, h, PR_FX_SZ, PR_FX_HDR + PR_FX_RAW + e, PR_FX_RX) == 1 {
                    e = wadd(e, wadd(24, wadd(wmul(imp_kept_n, 64), imp_kept_used)));
                }
                store64(h + 432, e);           // the write set's and receipts' end (pr_fx_ee)
            }
        }
    }
    store64(h + 8, st);
    syscall6(60, 0, 0, 0, 0, 0, 0);
    return 0;
}

// Forks the build child (pr_fx_child builds and exits): its pid, 0 when
// the fork failed.
@span(parent, 32) fn pr_fx_spawn(parent: u64, view: View, ts_ms: Millis) -> FxLive {
    pr_ppid = nd_getpid();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 { ly_child(); pr_fx_child(parent, view, ts_ms, imp_pdeath_lfd(pr_ppid)); }
    if pid > 18446744073709547520 { return 0; }
    return pid;
}

// Starts the child building the block this validator would propose at
// view on parent (the glue set the consensus context): 1 started; else
// the build runs here (pr_sp_build). A backend whose state only this
// process may read builds here too: disk3's record table has one writer
// (node/state_disk3.tl sb_store_load sets if_par_veto), so a build child
// halted (exit 92) at its first state read, at every view.
@span(parent, 32) fn pr_fork(parent: u64, view: View, ts_ms: Millis) -> u64 {
    pr_fx_reap(0); pr_fx_ps = 0;                    // a new child: no deferred load of the last one's block
    pr_sp_ok = 0;
    if ovl_on() == 0 || vt_self_check != 0 || if_par_veto != 0 || if_root_here != 0 {
        return pr_sp_build(parent, view, ts_ms);
    }
    if pr_fx == 0 {
        return pr_sp_build(parent, view, ts_ms);     // no mapping (pr_fx_init): built here
    }
    let h = pr_fxm();
    pr_fx_gen = wadd(pr_fx_gen, 1);
    store64(h, pr_fx_gen);
    store64(h + 8, 1);
    store64(h + 32, view);
    store64(h + 40, vt_ctx_pview);
    store64(h + 48, vt_ctx_epoch);
    store64(h + 56, ts_ms);
    mem_copy(h + 104, parent, 32);
    store64(h + PR_FX_RX, 0);
    store64(h + 368, 0);
    pr_fx_t0 = imp_now_ms();
    pb_fx_fork(view);                               // TL_BP=1: the child's parts, when we lead view (node/pr_bp.tl)
    let c = pr_fx_spawn(parent, view, ts_ms);
    if c == 0 {
        pb_fx_gone();
        return pr_sp_build(parent, view, ts_ms);
    }
    if imp_wm_box != 0 {
        imp_px_pub = 0;            // the child's warm build may take the workers' records
    }
    pr_fx_park(c);
    vt_n_spec_forks = wadd(vt_n_spec_forks, 1);
    vt_n_spec_built = wadd(vt_n_spec_built, 1);
    return 1;
}

// The child's block for vt_node_propose's arguments, its digest at out: 1
// when it was built and is now a verified candidate, else 0.
var pr_fx_hs: u64;                 // the taken child's head start: the view's ts less its fork's (ms)
var pr_fx_dd: u64;                 // 1 (val_glue node_propose): the overlay's load waits for the block's broadcast
// The taken block's overlay from the child's write set (slot s, its parent
// parent): 1 when it holds it (VtSt.Valid), else 0 (counted as lost).
@pre(s < VT_N) @span(parent, 32) fn pr_fx_load(s: u64, parent: u64) -> u64 {
    pr_fx_ps = 0;
    if vt_st[s] == VtSt.Valid { return 1; }
    state_abort();
    let at = parent;
    if vt_have_tip == 1 && mem_eq(parent, bufaddr(vt_tip), 32) == 1 { at = bufaddr(vt_tip); }
    let h = pr_fxm();
    let ok = 0;
    let wn = mem_ld64(h, PR_FX_SZ / 8, 3);      // the write set's length (a bad one: not loaded)
    @ignore("any failed step leaves ok 0, handled on the next lines") if vtx_ovl_open(at) == IfRes.Ok && pr_x_begin_block(s) == IfRes.Ok && wn <= PR_FX_SZ - PR_FX_HDR - PR_FX_RAW && ovl_load(mem_sl(h, PR_FX_SZ, PR_FX_HDR + PR_FX_RAW, wn), wn) == IfRes.Ok && vtx_ovl_seal(mem_sl(h, PR_FX_SZ, 136, 32)) == IfRes.Ok { ok = 1; }
    vt_rewind_rec();                            // the tip by its kept record (no decode)
    if ok == 0 { vt_n_spec_lost = wadd(vt_n_spec_lost, 1); return 0; }
    vt_mark_ok(s);
    vt_code[s] = 0;
    vt_n_self = wadd(vt_n_self, 1);
    return 1;
}

// The child's finished block at dig kept (pr_fx_take: the child decoded
// it), its slot returned (VT_N when not kept). On parent: the next child
// pre-faults as much as this one wrote (pr_fx_child), and its parent
// record comes from the child's seal (vt_ad_built).
@span(dig, 32, parent, 32) fn pr_fx_keep(dig: u64, parent: u64) -> u64 {
    let h = pr_fxm();
    vt_node_keep(dig, h + PR_FX_HDR, load64(h + 16), load64(h + 320), load64(h + 328), h + 104);
    let s = vt_find(dig);
    if s >= VT_N || mem_eq(bufaddr(vt_par) + s * 32, parent, 32) == 0 {
        return s;
    }
    pr_fx_eb = load64(h + 16);
    if pr_fx_eb > PR_FX_RAW { pr_fx_eb = PR_FX_RAW; }
    pr_fx_ee = load64(h + 432);
    if pr_fx_ee > PR_FX_SZ - PR_FX_HDR - PR_FX_RAW { pr_fx_ee = PR_FX_SZ - PR_FX_HDR - PR_FX_RAW; }
    if load64(h + 368) == 1 {
        vt_ad_built(dig, h + 400, load64(h + 320), load64(h + 328), load64(h + 376), load64(h + 384), load64(h + 392));
    }
    return s;
}

// Takes the child's block for view on parent (1, its digest at out), else
// 0. With pr_fx_dd its overlay is left to the next call (pr_fx_ps: found by its digest), which
// node_propose makes after it broadcast the block: the peers start their
// verification without waiting for the load.
@nondeterministic("takes the speculative build child's proposal when it matches the parent, view and age, waiting for it (0.2 ms nanosleep) until a monotonic-clock deadline: the proposal's contents depend on timing, validators re-execute it") @span(parent, 32, out, 32) fn pr_fx_take(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    if pr_fx_ps == 1 {
        let ps = vt_find(pr_fxm() + 136);
        if ps < VT_N && mem_eq(bufaddr(vt_par) + ps * 32, parent, 32) == 1 { return pr_fx_load(ps, parent); }
    }
    pr_fx_ps = 0;
    if pr_fx_pid[0] == 0 {
        return 0;
    }
    let h = pr_fxm();
    if load64(h) != pr_fx_gen || load64(h + 32) != view || load64(h + 40) != vt_ctx_pview || load64(h + 48) != vt_ctx_epoch || vt_extra_n != 0 || mem_eq(h + 104, parent, 32) == 0 || ts_ms > wadd(load64(h + 56), PR_SP_AGE_MS) {
        if load64(h) == pr_fx_gen && load64(h + 32) <= view {
            // a child for this view or an earlier one is no use to any
            // proposal now: stop it before this build, which would
            // otherwise run beside it (and find the warm-build workers
            // held: node/import.tl imp_wm_hand)
            pr_fx_reap(load64(h + 8));
        }
        return 0;
    }
    pr_fx_hs = 0;
    let t0 = load64(h + 56);
    if ts_ms > t0 {
        pr_fx_hs = ts_ms - t0;
    }
    if load64(h + 8) == 1 {
        vt_n_spec_waits = wadd(vt_n_spec_waits, 1);
        let dl = wadd(wadd(pr_fx_t0, vt_build_ms), PR_FX_WAIT_MS);
        let k = 0;
        while k < 100000000 && load64(h + 8) == 1 && imp_now_ms() < dl fuel 100000000 {
            store64(bufaddr(pr_fx_ts), 0);
            store64(bufaddr(pr_fx_ts) + 8, 200000);         // 0.2 ms
            syscall6(35, bufaddr(pr_fx_ts), 0, 0, 0, 0, 0);
            pb_fx_pump();                          // TL_BP=1: its parts go out meanwhile
            k = k + 1;
        }
    }
    let st = load64(h + 8);
    pr_fx_reap(st);
    if st != 2 {
        vt_n_spec_lost = wadd(vt_n_spec_lost, 1);
        return 0;
    }
    imp_px_blocks = wadd(imp_px_blocks, load64(h + 168));    // the child's TL_PAR counts
    imp_px_rep = wadd(imp_px_rep, load64(h + 176));
    imp_px_run = wadd(imp_px_run, load64(h + 184));
    let dig = h + 136;
    let s = pr_fx_keep(dig, parent);
    if s >= VT_N || mem_eq(bufaddr(vt_par) + s * 32, parent, 32) == 0 {
        vt_n_spec_lost = wadd(vt_n_spec_lost, 1);
        return 0;
    }
    if vt_st[s] != VtSt.Valid && pr_fx_dd == 1 { pr_fx_ps = 1; } else if pr_fx_load(s, parent) == 0 { return 0; }
    // the child's receipts, kept as pr_seal keeps a build's
    vt_rx_take(dig, h, PR_FX_SZ, PR_FX_RX);
    mem_copy(out, dig, 32);
    pr_ms = load64(h + 64);
    pr_ms_sel = load64(h + 72);
    pr_ms_exec = load64(h + 80);
    pr_nsel = load64(h + 88);
    pr_selcap = load64(h + 96);
    let g = 0;
    while g < PR_G_N fuel PR_G_N {
        pr_stg[g] = mem_ld64(h, PR_FX_SZ / 8, PR_FX_STG / 8 + g);
        g = g + 1;
    }
    pr_pre = 1;
    vt_propose_code = 0;
    vt_n_spec_used = wadd(vt_n_spec_used, 1);
    pb_sp_used(view);
    pr_ntx();
    return 1;
}

@span(parent, 32, out, 32) fn vt_node_propose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    if pb_sp_skip(view) == 1 {
        pr_fx_reap(0);               // TL_BP_SPDROP: the speculative block not taken (node/pr_bp.tl)
        pr_sp_ok = 0;
    }
    if pr_fx_take(parent, view, ts_ms, out) == 1 {
        pr_sp_ok = 0;
        vt_n_propose = wadd(vt_n_propose, 1);
        return 1;
    }
    if pr_sp_ok == 1 && view == pr_sp_view && vt_extra_n == 0 && vt_ctx_epoch == pr_sp_epoch && vt_ctx_pview == pr_sp_pview && ts_ms <= wadd(pr_sp_ts, PR_SP_AGE_MS) && mem_eq(parent, bufaddr(pr_sp_par), 32) == 1 {
        pr_sp_ok = 0;
        let s = vt_find(bufaddr(pr_sp_dig));
        if s < VT_N && vt_st[s] == VtSt.Valid && mem_eq(bufaddr(vt_par) + s * 32, parent, 32) == 1 {
            mem_copy(out, bufaddr(pr_sp_dig), 32);
            pr_ms = pr_sp_ms;
            pr_ms_sel = pr_sp_sel;
            pr_ms_exec = pr_sp_exec;
            pr_nsel = pr_sp_nsel;
            pr_selcap = pr_sp_cap;
            let g = 0;
            while g < PR_G_N fuel PR_G_N {
                pr_stg[g] = pr_sp_stg[g];
                g = g + 1;
            }
            pr_pre = 2;
            vt_propose_code = 0;
            vt_n_spec_used = wadd(vt_n_spec_used, 1);
            pb_sp_used(view);
            vt_n_propose = wadd(vt_n_propose, 1);
            pr_ntx();
            return 1;
        }
    }
    pr_sp_ok = 0;
    return pr_propose(parent, view, ts_ms, out);
}

unitless vt_n_build_gas "a count of entries a build left out for lack of block gas, not an amount of gas";
unitless vt_n_build_time "a count of entries held by their validity window, not a time";
unitless pr_timec "per mempool slot a 0/1 flag: counted in vt_n_build_time, not a time";
unitless pr_cls_nonce "a status (always 0): the nonce check it makes goes to pr_nchk and pr_nkey, not the result";
unitless pr_preclassify.ts_ms "milliseconds, divided by 1000 inline into imp_hf_at's Timestamp (a unit divided by a plain number keeps its unit), so it is passed plain";
unitless pr_select.ts_ms "milliseconds, divided by 1000 inline into imp_hf_at's Timestamp (a unit divided by a plain number keeps its unit), so it is passed plain";
unitless pr_lead_first.ts_ms "milliseconds, divided by 1000 inline into imp_hf_at's Timestamp (a unit divided by a plain number keeps its unit), so it is passed plain";
unitless pr_spec_classify.ts "milliseconds, divided by 1000 inline into imp_hf_at's Timestamp (a unit divided by a plain number keeps its unit), so it is passed plain";
unitless pr_block_decode.gas "gas used, kept u64: this one-line forwarder is inlined where callers pass the literal 0, and tl0c binds a literal argument as an immediate only for a parameter spelled u64 (a unit here changes the ELF)";
unitless pr_block.gas "gas used, kept u64: this one-line forwarder is inlined where callers pass the literal 0, and tl0c binds a literal argument as an immediate only for a parameter spelled u64 (a unit here changes the ELF)";
unitless pr_fee_own.ts_ms "milliseconds, kept plain: its copy ts goes to imp_hf_at's Timestamp divided by 1000, and typing it would need a typed let, which stops tl0c inlining this function (an ELF change)";
