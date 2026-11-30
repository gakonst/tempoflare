// Block import pipeline (node lane), the part a replay follower runs per
// decoded block. Mirrors tempoxyz/tempo crates/evm/src/consensus/mod.rs
// (TempoConsensus) over reth's EthBeaconConsensus and
// reth_consensus_common::validation:
//
//   imp_header_alone   validate_header: reth's standalone checks (extra data
//                      <= 10 KiB, gas used <= gas limit, gas limit <= 2^63-1,
//                      base fee present, post-merge difficulty 0, nonce 0,
//                      ommers hash = keccak(rlp([])), Shanghai withdrawals
//                      root, Cancun blob fields) then Tempo's: millis part
//                      < 1000, shared gas limit and general gas limit as the
//                      hardfork defines them.
//   imp_header_parent  validate_header_against_parent: number = parent + 1,
//                      parent hash = keccak(rlp(parent header)), gas limit
//                      within parent/1024 and >= 5000, base fee per Tempo's
//                      next_block_base_fee, excess blob gas, and
//                      timestamp_millis strictly increasing.
//   imp_body           validate_body_against_header: ommers hash of the body,
//                      transactions root, withdrawals root (empty lists are
//                      checked here; others through the trie_* hooks).
//   imp_execute        senders, execution, gas used sum, receipts root, logs
//                      bloom and state root through the iface.tl hooks.
//
// The consensus context (epoch, view, parent_view, proposer) is not checked
// by the header checks: TempoConsensus's header validation does not look at
// it. From T14 the executor reads its proposer (imp_benef_check).
// Build after rt, hex, keccak, rlp, codec, tempo and node/iface.tl.

@deterministic;

// Result codes (0 = ok). Labels in the driver follow this order.
enum ImpErr {
    Millis = 1,
    SharedGas,
    GeneralGas,
    Extra,
    GasUsed,
    GasLimitMax,
    BaseFeeMissing,
    Difficulty,
    Nonce,
    OmmersHash,
    WdRootMissing,
    BlobFields,
    ParentHash,
    Number,
    GasLimitDelta,
    GasLimitMin,
    BaseFee,
    ExcessBlob,
    Timestamp,
    OmmersBody,
    TxRoot,
    WdRoot,
    TxInvalid,
    GasSum,
    ReceiptsRoot,
    Bloom,
    StateRoot,
    Sender,
    SystemTx,   // system tx invalid, misplaced, missing or duplicated
    SubblockTx, // a 0x76 tx with the subblock nonce key prefix (0x5b)
    Genesis,     // block 0 differs from the chainspec genesis
    GenesisState, // block 0's state root differs from the alloc's
    IncentiveGas, // T4+: a tx spilled past the non-shared or general (non-payment) gas budget
    DkgOutcome,   // T15+: a boundary block's DKG outcome differs from the parent state
    Beneficiary,   // T14+: the beneficiary is not the proposer's ValidatorConfigV2 fee recipient
    TxGasLimit,    // a tx's gas limit exceeds the gas the block has left before it
    // imp_execute: a hook the stage needs is still a stub.
    UnavSender = 101,
    UnavState,
    UnavExec,
    UnavTrie,
    UnavStateRoot,
    UnavCap,        // a capacity limit was hit (cap_full)
    UnavPxw,        // a persistent TL_PAR worker ran its part (node/vpx.tl)
}
const E_COUNT = 37;    // one past ImpErr.TxGasLimit: the driver labels follow this order

// Header field positions in alloy's Header (after the I_* in tempo.tl).
const I_OMMERS = 1;
const I_BLOOM = 6;
const I_DIFFICULTY = 7;
const I_EXTRA = 12;
const I_MIX = 13;
const I_NONCE = 14;
const I_WD_ROOT = 16;
const I_BLOB_USED = 17;
const I_EXCESS_BLOB = 18;
const I_BEACON_ROOT = 19;
const B_TXS = 1;
const B_OMMERS = 2;
const B_WDS = 3;

const MAX_EXTRA = 10240;
const MAX_GAS_LIMIT = 9223372036854775807;
const MIN_GAS_LIMIT = 5000;
const GAS_LIMIT_DIV = 1024;
const T0_BASE_FEE = 10000000000;
const T1_BASE_FEE = 20000000000;
const T7_FEE_CAP = 12000000000;
const T7_FEE_FLOOR = 600000000;
const T7_GAS_TARGET = 10000000;
const T7_FEE_DENOM = 8;
const T1_GENERAL_GAS = 30000000;

// Tempo hardfork ordinals (crates/hardfork): Genesis, T0, T1, T1A, T1B,
// T1C, T2..T15.
const HF_N = 20;
const HF_TOP = HF_N - 1;              // imp_hf_at's highest fork index
const HF_NEVER = 0xffffffffffffffff;   // not scheduled
var imp_hf_ts: [Timestamp; HF_N];
// imp_hf_at's one-entry cache: every writer of imp_hf_ts bumps imp_hf_gen,
// and a cached answer holds only for its generation and for timestamps in
// [imp_hf_c_lo, imp_hf_c_hi), the range over which the scan gives it.
var imp_hf_gen: u64;
var imp_hf_c_gen: u64;   // generation of the cached answer (0: none)
var imp_hf_c_lo: u64;
var imp_hf_c_hi: u64;
var imp_hf_c_f: Hardfork;
var imp_chain: u64;
// The chainspec's fork schedule (genesis.json config t0Time .. t15Time; the
// drivers' V lines): imp_cfg_fork sets one fork's activation over the
// built-in schedule of the chain id, which imp_init applies (and at once
// when imp_init already ran). Without V lines a chain keeps its built-in
// schedule: mainnet, Moderato, and 1337 (T13 at genesis); with V lines,
// forks they leave out are not scheduled.
var imp_cfg_set: [u64; HF_N];
var imp_cfg_ts: [Timestamp; HF_N];
var imp_cfg_any: u64;     // a V line was read
var imp_cfg_ggl: u64;     // "V g": genesis config.generalGasLimit (0: none)
var imp_inited: u64;

var imp_tmp: u64;        // 64 bytes scratch
var imp_hash: [u8; 32];       // 32: keccak of the current header
var imp_empty_ommers: u64; // 32: keccak(0xc0)
var imp_empty_root: u64; // 32: keccak(0x80)
unitless imp_empty_root "the empty trie's root keccak(0x80), copied as the empty receipts root and the empty state root alike, so no one root unit";
var imp_env: u64;        // BE_SIZE
var imp_senders: u64;    // 32 per tx
// Sender hints (a follower's N line, from drivers/node_senders.tl): per tx a
// status byte (0: recovered there) and the 20-byte sender. imp_execute1
// takes the next block's senders from them when it has imp_hint_n == its tx
// count, recovers each tx whose status is not 0 itself, and clears them.
var imp_hint: u64;       // 21 per tx
var imp_hint_n: u64;
var imp_hx: u64;         // HD_HX per tx: handler.tl's recovery hints
var imp_hx_n: u64;       // txs a Y worker filled imp_hx for (with imp_hint_n)
var imp_hinted: u64;     // txs whose sender came from a hint (a count)
var imp_bloom: u64;      // 256
var imp_rbloom: u64;     // 256
var imp_root: StateRoot;       // 32
var imp_sys: u64;        // 1 byte per tx: 1 for a Tempo system tx
var imp_zero20: u64;     // 32 zero bytes
var imp_ehash: CodeHash;      // 32: keccak("")
var imp_bal: u64;        // 32 scratch
const IMP_MAX_TX = 65536;
// Steps a constant-time stage of the block pipeline may take (a header
// field, a lane's gas bookkeeping, a clock read): the @bound of what
// imp_execute1 calls once per block or per transaction outside execution,
// so IMP_MAX_TX of them stay linear in the block.
const IMP_STEP_COST = 96;
const SYSTEM_TX_COUNT = 1;
const SUBBLOCK_NONCE_PREFIX = 0x5b;
// Legacy tx fields (tempo.tl S_LEGACY).
const LG_NONCE = 0;
const LG_GAS_PRICE = 1;
const LG_GAS = 2;
const LG_TO = 3;
const LG_VALUE = 4;
const LG_DATA = 5;
const LG_V = 6;
const LG_R = 7;
const LG_S = 8;
const T_NONCE_KEY = 6;

// The parent: the previous block imported (imp_have_parent = 1).
var imp_have_parent: u64;
var imp_p_hash: BlockHash;     // 32
var imp_p_state_root: StateRoot; // 32
// Deferred state roots (a bulk replay, the follower's Q line): with
// imp_root_every > 1 only a block whose number is a multiple of it computes
// and checks the state root, which then covers every block since the last
// check, as a pipeline sync checks only its target's root; the others commit
// with imp_root_deferred = 1 and skip their parent-root check.
var imp_root_every: u64;
unitless imp_root_every "a 0/1 switch: check every block's state root, not a root";
var imp_root_deferred: u64;
unitless imp_root_deferred "a 0/1 switch: this block's state root check is deferred, not a root";
var imp_p_number: BlockNum;
var imp_p_ms: Millis;
var imp_p_gas_limit: Gas;
var imp_p_gas_used: Gas;
var imp_p_base_fee: u64;
var imp_p_excess: u64;
var imp_p_blob_used: u64;

// Per-block outcomes of imp_body and imp_execute.
var imp_tx_root_checked: u64; // 1 when the tx root was verified
unitless imp_tx_root_checked "a 0/1 flag: the transactions root was verified, not a root";
var imp_exec_reached: u64;    // 0 none, 1 senders, 2 executed, 3 roots matched
var imp_gas_sum: Gas;

// The buffers imp_init maps, as spans (span globals: each is 0 until
// imp_init's nd_alloc, and these halt on 0).
@halts("unreviewed") @span(return, 64) fn imp_tmp_m() -> u64 { if imp_tmp == 0 { exit(95); } return imp_tmp; }
@halts("unreviewed") @span(return, 32) fn imp_eo_m() -> u64 { if imp_empty_ommers == 0 { exit(95); } return imp_empty_ommers; }
@halts("unreviewed") @span(return, 32) fn imp_er_m() -> u64 { if imp_empty_root == 0 { exit(95); } return imp_empty_root; }
@halts("unreviewed") @span(return, BE_SIZE) fn imp_env_m() -> u64 { if imp_env == 0 { exit(95); } return imp_env; }
@halts("unreviewed") @span(return, 256) fn imp_bloom_m() -> u64 { if imp_bloom == 0 { exit(95); } return imp_bloom; }
@halts("unreviewed") @span(return, 256) fn imp_rbloom_m() -> u64 { if imp_rbloom == 0 { exit(95); } return imp_rbloom; }
@halts("unreviewed") @span(return, 32) fn imp_root_m() -> u64 { if imp_root == 0 { exit(95); } return imp_root; }
@halts("unreviewed") @span(return, 32) fn imp_p_hash_m() -> u64 { if imp_p_hash == 0 { exit(95); } return imp_p_hash; }
@halts("unreviewed") @span(return, IMP_MAX_TX) fn imp_sys_m() -> u64 { if imp_sys == 0 { exit(95); } return imp_sys; }
@halts("unreviewed") @span(return, 32) fn imp_bal_m() -> u64 { if imp_bal == 0 { exit(95); } return imp_bal; }
@halts("unreviewed") @span(return, 32) fn imp_ehash_m() -> u64 { if imp_ehash == 0 { exit(95); } return imp_ehash; }

// A chain id as imp_init takes it, with where its fork schedule comes from.
// imp_init installs the schedule of the input's V lines when it had any (the
// genesis chainspec: node/genesis.sh, scripts/node-devnet/follow.sh), else
// the chain id's built-in one: mainnet 4217 and Moderato 42431 as
// crates/hardfork has them, generate-localnet's 1337 with every fork through
// T13 at genesis, and mainnet's for any other id. SchedChain is gated (161)
// and has no variants, so a value is made only by its two makers here:
// imp_sched_spec, which needs the function that calls it to read the input's
// V lines itself (imp_v_line; error 163 otherwise, so a driver that drops a
// V line's forks, as the validator did in ba7b200d, does not compile), and
// imp_sched_builtin, the one audited way to run a built-in schedule on
// purpose (a model checker, a refinement test, a driver whose input has no
// chainspec). Both expand to the chain id itself: no code at run time.
enum SchedChain gate() {
}

@needs(imp_v_line) @expand fn imp_sched_spec(chain: u64) -> SchedChain { return SchedChain(chain); }
@expand fn imp_sched_builtin(chain: u64) -> SchedChain { return SchedChain(chain); }

fn imp_init(chain: SchedChain) -> u64 {
    imp_chain = chain;
    exec_start();                // one-time exec start-up (idempotent)
    imp_px_init();               // TL_PAR workers (in-block parallel execution)
    st_nocow_set(imp_env(bufaddr(imp_nc_k), 9, 1));   // TL_NOCOW (store/state.tl st_x_on)
    trie_init();                 // ordered-trie allocations (idempotent)
    imp_tmp = nd_alloc(64);
    imp_empty_ommers = nd_alloc(32);
    imp_empty_root = nd_alloc(32);
    imp_env = nd_alloc(BE_SIZE);
    imp_senders = nd_alloc(IMP_KEPT_REC);
    imp_hint = nd_alloc(IMP_HINT_BYTES);
    imp_hx = nd_alloc(IMP_HX_BYTES);
    imp_bloom = nd_alloc(256);
    imp_rbloom = nd_alloc(256);
    imp_root = nd_alloc(32);
    imp_b_rroot = nd_alloc(32);
    imp_p_hash = nd_alloc(32);
    imp_p_state_root = nd_alloc(32);
    imp_sys = nd_alloc(IMP_MAX_TX);
    imp_skip = nd_alloc(IMP_MAX_TX);
    imp_clk = nd_alloc(16);
    imp_zero20 = nd_alloc(32);
    imp_ehash = nd_alloc(32);
    imp_bal = nd_alloc(32);
    keccak256(imp_zero20, 0, imp_ehash);
    let t = imp_tmp_m();
    store8(t, 0xc0);
    keccak256(t, 1, imp_eo_m());
    store8(t, 0x80);
    keccak256(t, 1, imp_er_m());
    // crates/hardfork/src/constants.rs activation timestamps (tempo v1.19.0;
    // tests/node/fork_schedule pins them, so drift fails there).
    if chain == SchedChain(42431) {
        imp_hf_ts[1] = 1770303600;
        imp_hf_ts[2] = 1770303600;
        imp_hf_ts[3] = 1771858800;
        imp_hf_ts[4] = 1771858800;
        imp_hf_ts[5] = 1773068400;
        imp_hf_ts[6] = 1774537200;
        imp_hf_ts[7] = 1776780000;
        imp_hf_ts[8] = 1778767200;
        imp_hf_ts[9] = 1780495200;
        imp_hf_ts[10] = 1781791200;
        imp_hf_ts[11] = 1783000800;
        imp_hf_ts[12] = 1785160800;
        imp_hf_ts[13] = 1785938400;
        imp_hf_ts[14] = 1787234400;
        imp_hf_ts[15] = 1788962400;
        imp_hf_ts[16] = 1791468000;
        imp_hf_ts[17] = 1793286000;
        imp_hf_ts[18] = 1795532400;   // T14 (Nov 24th 2026 15:00 UTC)
        imp_hf_ts[19] = HF_NEVER;     // T15: not scheduled on Moderato
    } else if chain == SchedChain(1337) {
        // generate-localnet --hardfork T13 (scripts/node-devnet): every fork
        // through T13 active at genesis, later ones unscheduled.
        let f = 1;
        while f < HF_N fuel HF_N {
            imp_hf_ts[f] = 0;
            if f > Hardfork.T13 {
                imp_hf_ts[f] = HF_NEVER;
            }
            f = f + 1;
        }
    } else {
        imp_hf_ts[1] = 0;
        imp_hf_ts[2] = 1770908400;
        imp_hf_ts[3] = 1770908400;
        imp_hf_ts[4] = 1771858800;
        imp_hf_ts[5] = 1773327600;
        imp_hf_ts[6] = 1774965600;
        imp_hf_ts[7] = 1777298400;
        imp_hf_ts[8] = 1779112800;
        imp_hf_ts[9] = 1781013600;
        imp_hf_ts[10] = 1782223200;
        imp_hf_ts[11] = 1783605600;
        imp_hf_ts[12] = 1785420000;
        imp_hf_ts[13] = 1786024800;
        imp_hf_ts[14] = 1787320800;
        imp_hf_ts[15] = 1789048800;
        imp_hf_ts[16] = 1791900000;
        imp_hf_ts[17] = 1793718000;
        imp_hf_ts[18] = 1796742000;   // T14 (Dec 8th 2026 15:00 UTC)
        imp_hf_ts[19] = HF_NEVER;     // T15: not scheduled on mainnet
    }
    // V lines are the chain spec's whole schedule: a fork they leave out is
    // not scheduled (reth's chainspec without its t<N>Time).
    let c = 1;
    while c < HF_N fuel HF_N {
        if imp_cfg_any == 1 {
            imp_hf_ts[c] = HF_NEVER;
        }
        if imp_cfg_set[c] == 1 {
            imp_hf_ts[c] = imp_cfg_ts[c];
        }
        c = c + 1;
    }
    imp_hf_gen = wadd(imp_hf_gen, 1);
    imp_inited = 1;
    imp_have_parent = 0;
    if_bh_reset();
    exec_genesis_fork(imp_hf_at(0));   // forks active at genesis (tl-exec forks.tl)
    return 0;
}

// Fork f (node ordinal 1 = T0 .. HF_N - 1 = T15) activates at timestamp ts
// (HF_NEVER: not scheduled). 1 for an ordinal out of range.
@total fn imp_cfg_fork(f: u64, ts: Timestamp) -> u64 {
    if f == 0 || f >= HF_N {
        return 1;
    }
    imp_cfg_set[f] = 1;
    imp_cfg_ts[f] = ts;
    imp_cfg_any = 1;
    if imp_inited == 1 {
        imp_hf_ts[f] = ts;
        imp_hf_gen = wadd(imp_hf_gen, 1);
        exec_genesis_fork(imp_hf_at(0));
    }
    return 0;
}

// Schedules fork ordinal f at timestamp ts (seconds) over the chain's
// schedule (K lines, tests only): test vectors run a rule of an unscheduled
// fork (such as T15's boundary check) on real blocks.
@total fn imp_set_fork(f: u64, ts: Timestamp) -> u64 {
    if f > 0 && f < HF_N {
        imp_hf_ts[f] = ts;
        imp_hf_gen = wadd(imp_hf_gen, 1);
    }
    return 0;
}

// V <ordinal> <timestamp | n>: one chainspec fork line (node/genesis.sh,
// scripts/node-devnet/follow.sh); n is not scheduled. V g <gas>: the
// chainspec's general gas limit override (genesis config.generalGasLimit).
// The drivers call this with the input at the line's first argument. A
// driver takes the whole line here: imp_v_gas alone (only imp_v_line holds
// its grant, error 90 elsewhere) would drop the fork lines and keep the
// chain id's built-in schedule, as the validator did on a T15 genesis.
@grant(vline) @total fn imp_v_line() -> u64 {
    if imp_v_gas() == 1 {
        return 0;
    }
    let f = get_dec();
    skip_sp();
    let i = ip;
    if i < in_len && i < IN_CAP && inb[i] == 'n' {
        ip = i + 1;
        return imp_cfg_fork(f, HF_NEVER);
    }
    return imp_cfg_fork(f, get_dec());
}

// The latest fork active at timestamp ts (seconds).
// The answer f holds for every timestamp t with imp_hf_ts[f] <= t (any t for
// f = 0) and t < imp_hf_ts[g] for each later fork g: the scan passed those g,
// so it keeps their least activation as the cache's upper bound.
@ensures(imp_hf_gen == old(imp_hf_gen) && imp_hf_c_gen == imp_hf_gen)
@modifies(imp_hf_c_gen, imp_hf_c_lo, imp_hf_c_hi, imp_hf_c_f)
@total @bound(8 * HF_N) fn imp_hf_at(ts: Timestamp) -> Hardfork {
    if imp_hf_c_gen == imp_hf_gen && ts >= imp_hf_c_lo && ts < imp_hf_c_hi && imp_hf_gen != 0 {
        return imp_hf_c_f;
    }
    let hi = HF_NEVER;
    let i = 0;                          // f = HF_N - 1 - i, stepping down to 0
    while i < HF_TOP fuel HF_N {
        let a = imp_hf_ts[HF_N - 1 - i];
        if ts >= a {
            break;
        }
        if a < hi {
            hi = a;
        }
        i = i + 1;
    }
    let f = HF_N - 1 - i;
    let lo = 0;
    if f > 0 {
        lo = imp_hf_ts[f];
    }
    imp_hf_c_gen = imp_hf_gen;
    imp_hf_c_lo = lo;
    imp_hf_c_hi = hi;
    imp_hf_c_f = Hardfork(f);
    return Hardfork(f);
}

// A decoded TempoHeader's slot and its alloy header's (tl0c units): the
// helpers that apply imp_inner take the first, so passing them the inner
// one is error 112 (drivers/node_valrpc.tl's imp_u(in2, I_GAS_USED), a
// field of the inner's inner: stale pool words compared, bugrev/hdr_inner_twice).
unit TempoHdr;
unit InnerHdr;

@total @bound(IMP_STEP_COST) fn imp_inner(hdr: TempoHdr) -> InnerHdr {
    return fld(hdr, H_INNER);
}

// u64 field k of the alloy header inside TempoHeader slot hdr.
@total @bound(IMP_STEP_COST) fn imp_u(hdr: TempoHdr, k: u64) -> u64 {
    return pool_v(fld(imp_inner(hdr), k));
}

@total fn imp_has(hdr: TempoHdr, k: u64) -> u64 {
    if k < pool_l(imp_inner(hdr)) {
        return 1;
    }
    return 0;
}

@total fn imp_ms(hdr: TempoHdr) -> Millis {
    return tp_add(tp_mul(imp_u(hdr, I_TIMESTAMP), 1000), pool_v(fld(hdr, H_MILLIS)));
}

@total @span(a, n) @pre(n <= 65536) fn imp_zero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 65536 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// alloy BaseFeeParams::next_block_base_fee(gas_used, T7_GAS_TARGET, base)
// with (denominator 8, elasticity 1), clamped to [floor, cap] (TIP-1067).
// base * d / (target * 8) is split so it cannot overflow.
@total fn imp_t7_base_fee(base: u64, used: u64) -> u64 {
    let den = T7_GAS_TARGET * T7_FEE_DENOM;
    let r = base;
    if used > T7_GAS_TARGET {
        let d = used - T7_GAS_TARGET;
        let x = tp_add(tp_mul(base / den, d), tp_mul(base % den, d) / den);
        if x < 1 {
            x = 1;
        }
        r = tp_add(base, x);
    } else if used < T7_GAS_TARGET {
        let d = T7_GAS_TARGET - used;
        let x = tp_add(tp_mul(base / den, d), tp_mul(base % den, d) / den);
        if x >= base {
            r = 0;
        } else {
            r = base - x;
        }
    }
    if r < T7_FEE_FLOOR {
        r = T7_FEE_FLOOR;
    }
    if r > T7_FEE_CAP {
        r = T7_FEE_CAP;
    }
    return r;
}

// TempoChainSpec::next_block_base_fee(parent, target timestamp).
@total fn imp_next_base_fee(ts: Timestamp) -> u64 {
    let f = imp_hf_at(ts);
    if hf_at(f, Hardfork.T7) {
        return imp_t7_base_fee(imp_p_base_fee, imp_p_gas_used);
    }
    if hf_at(f, Hardfork.T1) {
        return T1_BASE_FEE;
    }
    return T0_BASE_FEE;
}

// The header's timestamp checked: TempoConsensus::validate_header's millis
// part < 1000 (tempo crates/evm/src/consensus/mod.rs:84,
// InvalidTimestampMillisPart) is a token only imp_ts_ok makes, and
// imp_header_limits, the shared and general gas limits the fork at that
// timestamp selects, takes one, so the standalone checks read the fork
// only for a checked timestamp, in the reference's order (millis part, then
// the two limits). The strictly increasing timestamp_millis rule stays the
// last check of imp_header_parent, as in validate_header_against_parent
// (mod.rs:144-155): the reference checks the base fee, which also reads
// the fork at the timestamp, before it, so a token there would reorder
// which error a header breaking both reports.
// No bound against the local clock here, as in the reference: reth's
// EthBeaconConsensus::validate_header checks TimestampIsInFuture only before
// the merge (crates/ethereum/consensus/src/lib.rs:171-200 at reth f53574ac),
// and Tempo is post-merge from genesis; its consensus application decides
// a proposal on the header checks and only waits for the local clock to
// reach the timestamp before voting (tempo
// crates/consensus/src/consensus/application/impl.rs:582-585,
// wait_until_timestamp), which node/voter.tl vt_node_certify does through
// world voter_os's clock.
sealed TsOk = imp_ts_ok;

@total fn imp_ts_ok(hdr: u64) -> TsOk {
    if pool_v(fld(hdr, H_MILLIS)) >= 1000 {
        return 0;
    }
    return 1;
}

@total fn imp_header_alone(hdr: u64) -> u64 {
    let inner = imp_inner(hdr);
    let gl = imp_u(hdr, I_GAS_LIMIT);
    // EthBeaconConsensus::validate_header
    if pool_l(fld(inner, I_EXTRA)) > MAX_EXTRA {
        return ImpErr.Extra;
    }
    if imp_u(hdr, I_GAS_USED) > gl {
        return ImpErr.GasUsed;
    }
    if gl > MAX_GAS_LIMIT {
        return ImpErr.GasLimitMax;
    }
    if imp_has(hdr, I_BASE_FEE) == 0 {
        return ImpErr.BaseFeeMissing;
    }
    if pool_l(fld(inner, I_DIFFICULTY)) != 0 {
        return ImpErr.Difficulty;
    }
    if imp_zero(pool_span(fld(inner, I_NONCE), 8), 8) == 0 {
        return ImpErr.Nonce;
    }
    if mem_eq(pool_span(fld(inner, I_OMMERS), 32), imp_eo_m(), 32) == 0 {
        return ImpErr.OmmersHash;
    }
    if imp_has(hdr, I_WD_ROOT) == 0 {
        return ImpErr.WdRootMissing;
    }
    // Cancun: blob gas used, excess blob gas, parent beacon root present.
    // Tempo has no blob transactions, so blob gas used must be 0 (the
    // reference reaches the same through the body's blob gas sum).
    if imp_has(hdr, I_BEACON_ROOT) == 0 || imp_u(hdr, I_BLOB_USED) != 0 {
        return ImpErr.BlobFields;
    }
    // TempoConsensus::validate_header: the millis part, then the gas limits
    // the fork at its timestamp selects, read only under its TsOk
    let ok = imp_ts_ok(hdr);
    if ok == 0 {
        return ImpErr.Millis;
    }
    return imp_header_limits(hdr, ok);
}

// TempoConsensus::validate_header's shared and general gas limits, as the
// fork at the header's timestamp defines them, for a header whose timestamp
// imp_ts_ok checked.
@total fn imp_header_limits(hdr: u64, ok: TsOk) -> u64 {
    let gl = imp_u(hdr, I_GAS_LIMIT);
    let ts = imp_u(hdr, I_TIMESTAMP);
    let f = imp_hf_at(ts);
    let shared = gl / 10;
    if hf_at(f, Hardfork.T4) {
        shared = 0;
    }
    if pool_v(fld(hdr, H_SHARED_GAS)) != shared {
        return ImpErr.SharedGas;
    }
    if pool_v(fld(hdr, H_GENERAL_GAS)) != imp_general_gas(f, gl, shared) {
        return ImpErr.GeneralGas;
    }
    return 0;
}

@total fn imp_header_parent(hdr: u64) -> u64 {
    if imp_have_parent == 0 {
        return 0;
    }
    let inner = imp_inner(hdr);
    // validate_against_parent_hash_number
    if imp_u(hdr, I_NUMBER) != wadd(imp_p_number, 1) {
        return ImpErr.Number;
    }
    if mem_eq(pool_span(fld(inner, I_PARENT), 32), imp_p_hash_m(), 32) == 0 {
        return ImpErr.ParentHash;
    }
    // validate_against_parent_gas_limit
    let gl = imp_u(hdr, I_GAS_LIMIT);
    if gl > imp_p_gas_limit {
        if gl - imp_p_gas_limit >= imp_p_gas_limit / GAS_LIMIT_DIV {
            return ImpErr.GasLimitDelta;
        }
    } else if imp_p_gas_limit - gl >= imp_p_gas_limit / GAS_LIMIT_DIV {
        return ImpErr.GasLimitDelta;
    }
    if gl < MIN_GAS_LIMIT {
        return ImpErr.GasLimitMin;
    }
    // validate_against_parent_eip1559_base_fee
    if imp_u(hdr, I_BASE_FEE) != imp_next_base_fee(imp_u(hdr, I_TIMESTAMP)) {
        return ImpErr.BaseFee;
    }
    // validate_against_parent_4844: with no blob gas in the parent the
    // excess stays 0. (A parent with blob gas cannot pass imp_header_alone.)
    if imp_p_excess == 0 && imp_p_blob_used == 0 {
        if imp_u(hdr, I_EXCESS_BLOB) != 0 {
            return ImpErr.ExcessBlob;
        }
    }
    // timestamp_millis strictly increasing (allow_equal_timestamps = false)
    if imp_ms(hdr) <= imp_p_ms {
        return ImpErr.Timestamp;
    }
    return 0;
}

// Ordered-list root through the trie hooks for list slot lst, items
// encoded by enc_tx_2718_2 (txs) or enc_field2 (others). IF_* status; the root
// goes to out32.
@halts("unreviewed") @grant(decode) @span(out32, 32) fn imp_list_root(lst: u64, is_tx: u64, out32: u64) -> u64 {
    let s = trie_begin();
    if s != IfRes.Ok {
        return s;
    }
    let n = pool_l(lst);
    if n > IMP_MAX_TX {
        rt_fatal(97);            // more items than a block holds (the loop's fuel)
        return ImpErr.UnavCap;
    }
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        enc_init();
        enc_u64(k);
        let kl = wp;
        if is_tx == 1 {
            enc_tx_2718_k(wadd(pool_v(lst), k));
        } else {
            enc_field2(wadd(pool_v(lst), k));
        }
        let vl = wsub(wp, kl);
        s = trie_put(enc_at(0, kl), kl, enc_at(kl, vl), vl);
        if s != IfRes.Ok {
            return s;
        }
        k = k + 1;
    }
    return trie_root(out32);
}

fn imp_body(blk: u64) -> u64 {
    let hdr = fld(blk, 0);
    let inner = imp_inner(hdr);
    imp_tx_root_checked = 0;
    // ommers: keccak(rlp(body.ommers)) == ommers hash (and it is empty, by
    // imp_header_alone). An empty list is rlp 0xc0, whose hash is
    // imp_empty_ommers.
    let om = fld(blk, B_OMMERS);
    if pool_l(om) == 0 {
        if mem_eq(imp_eo_m(), pool_span(fld(inner, I_OMMERS), 32), 32) == 0 {
            return ImpErr.OmmersBody;
        }
    } else {
        enc_init();
        enc_field(DEC_DEP, om);
        let t = imp_tmp_m();
        keccak256(wb, wp, t);
        if mem_eq(t, pool_span(fld(inner, I_OMMERS), 32), 32) == 0 {
            return ImpErr.OmmersBody;
        }
    }
    // transactions root
    let txs = fld(blk, B_TXS);
    let txf = fld(inner, I_TX_ROOT);
    if pool_l(txs) == 0 {
        if mem_eq(pool_span(txf, 32), imp_er_m(), 32) == 0 {
            return ImpErr.TxRoot;
        }
        imp_tx_root_checked = 1;
    } else if imp_pa_txok() == 1 {
        imp_tx_root_checked = 1;         // a TL_PARX worker matched it
    } else {
        // a root that cannot be computed refuses the block, as a wrong one
        if imp_list_root(txs, 1, imp_root_m()) != IfRes.Ok {
            return ImpErr.TxRoot;
        }
        if mem_eq(pool_span(txf, 32), imp_root_m(), 32) == 0 {
            return ImpErr.TxRoot;
        }
        imp_tx_root_checked = 1;
    }
    // withdrawals root: the body must carry the list when the header has a
    // root (Shanghai), and its root must match. Tempo permits no
    // withdrawals (tempo crates/evm/src/block.rs
    // apply_pre_execution_changes: "withdrawals are not permitted"), so a
    // body that carries any is refused whatever the header's root: with a
    // root that differs the reference's body check refuses it
    // (BodyWithdrawalsRootDiff), with the root of its list its executor.
    let wdf = fld(inner, I_WD_ROOT);
    if pool_l(blk) <= B_WDS {
        return ImpErr.WdRoot;
    }
    let wds = fld(blk, B_WDS);
    if pool_l(wds) != 0 {
        return ImpErr.WdRoot;
    }
    if mem_eq(pool_span(wdf, 32), imp_er_m(), 32) == 0 {
        return ImpErr.WdRoot;
    }
    return 0;
}

// All header and body checks that need no state; first failure or 0.
fn imp_check(blk: u64) -> u64 {
    let hdr = fld(blk, 0);
    let e = imp_header_alone(hdr);
    if e != 0 {
        return e;
    }
    e = imp_header_parent(hdr);
    if e != 0 {
        return e;
    }
    return imp_body(blk);
}

// keccak(rlp(header)) into imp_hash.
@total fn imp_seal(blk: u64) -> u64 {
    enc_init();
    enc_field2(fld(blk, 0));
    keccak256(wb, wp, bufaddr(imp_hash));
    return 0;
}

@total @span(dst, n) @pre(n <= 32) fn imp_copy_span(dst: u64, slot: u64, n: u64) -> u64 {
    let i = 0;
    while i < 32 && i + 8 <= n fuel 32 {
        store64(dst + i, 0);
        i = i + 8;
    }
    while i < n fuel 32 {
        store8(dst + i, 0);
        i = i + 1;
    }
    if pool_p(slot) == 1 {
        mem_copy(dst, pool_o(slot), pool_l(slot));
    }
    return 0;
}

@total @span(return, BE_SIZE) fn imp_block_env(hdr: u64) -> u64 {
    let inner = imp_inner(hdr);
    let ts = imp_u(hdr, I_TIMESTAMP);
    let env = imp_env_m();
    store64(env + BE_NUMBER, imp_u(hdr, I_NUMBER));
    store64(env + BE_TIMESTAMP, ts);
    store64(env + BE_MILLIS, pool_v(fld(hdr, H_MILLIS)));
    store64(env + BE_GAS_LIMIT, imp_u(hdr, I_GAS_LIMIT));
    store64(env + BE_BASE_FEE, imp_u(hdr, I_BASE_FEE));
    store64(env + BE_GENERAL_GAS, pool_v(fld(hdr, H_GENERAL_GAS)));
    store64(env + BE_SHARED_GAS, pool_v(fld(hdr, H_SHARED_GAS)));
    store64(env + BE_CHAIN_ID, imp_chain);
    store64(env + BE_HARDFORK, imp_hf_at(ts));
    if_state_hf = imp_hf_at(ts);     // the extension rule of state_config_commitment
    imp_copy_span(env + BE_COINBASE, fld(inner, I_BENEFICIARY), 32);
    imp_copy_span(env + BE_PREVRANDAO, fld(inner, I_MIX), 32);
    imp_copy_span(env + BE_PARENT_HASH, fld(inner, I_PARENT), 32);
    imp_copy_span(env + BE_BEACON_ROOT, fld(inner, I_BEACON_ROOT), 32);
    return env;
}

// Logs bloom: for the address and each topic of each log, three 11-bit
// indices from keccak's first six bytes set bits in the 2048-bit filter.
// The indices of a 20- or 32-byte input are kept in IMP_BM_N direct-mapped
// entries of 5 words (the input as four words, then its length and the
// three indices, nonzero once filled): a hit compares the whole input and
// its length, so the bits are always its hash's. Token addresses, event
// signatures and the accounts a block pays repeat, so most items skip
// keccak.
const IMP_BM_N = 262144;
const IMP_BM_BYTES = 10485760;  // 40 * IMP_BM_N
var imp_bm: u64;
var imp_bh: [u8; 32];           // imp_bloom_add's keccak
// 1: imp_bloom_add hashes without the imp_bm cache. Set by a forked
// process that may lack the parent's imp_bm mapping (xe/xe_x4.tl's sealer:
// a mapping the kernel merged into a neighbour of FKS_MIN bytes or more is
// advised MADV_DONTFORK with it, store/fork_skip.tl).
var imp_bm_skip: u64;

// mmap'd: zero pages until an entry is written (m = 0 is empty)
@total @once fn imp_bm_once() -> u64 {
    if imp_bm == 0 {
        imp_bm = nd_mmap(IMP_BM_BYTES);
    }
    return 0;
}

// Sets the three bits of the indices packed in m (11 bits each) in bloom.
@total @span(bloom, 256) fn imp_bloom_bits(bloom: u64, m: u64) -> u64 {
    let i = 0;
    while i < 3 fuel 3 {
        let bit = (m >> (11 * i)) & 2047;
        let at = bloom + (255 - bit / 8);
        store8(at, load8(at) | (1 << (bit % 8)));
        i = i + 1;
    }
    return 0;
}

// ORs the bloom bits of the n bytes at a into bloom; a 20- or 32-byte
// input goes through the imp_bm cache.
@total @span(bloom, 256, a, n) fn imp_bloom_add(bloom: u64, a: u64, n: u64) -> u64 {
    let k0 = 0;
    let k1 = 0;
    let k2 = 0;
    let k3 = 0;
    let o = 0;
    let c = 0;
    if (n == 20 || n == 32) && n >= 20 && imp_bm_skip == 0 {
        imp_bm_once();
        k0 = load64(a);
        k1 = load64(a + 8);
        k2 = load64(a + 12);
        if n == 32 {
            k2 = load64(a + 16);
            k3 = load64(a + 24);
        }
        let h = wmul(k0 ^ wmul(k1, 0x9E3779B97F4A7C15) ^ wmul(k2 ^ k3 ^ n, 0xC2B2AE3D27D4EB4F), 0x165667B19E3779F9);
        o = 40 * ((h >> 40) & (IMP_BM_N - 1));
        if imp_bm != 0 {
            c = 1;
            let m = load64(imp_bm + o + 32);
            if m != 0 && load64(imp_bm + o) == k0 && load64(imp_bm + o + 8) == k1 && load64(imp_bm + o + 16) == k2 && load64(imp_bm + o + 24) == k3 && (m >> 33) == n {
                return imp_bloom_bits(bloom, m);
            }
        }
    }
    let hb = bufaddr(imp_bh);
    keccak256(a, n, hb);
    let m = n << 33;
    let i = 0;
    while i < 3 fuel 3 {
        let bit = (load8(hb + 2 * i) * 256 + load8(hb + 2 * i + 1)) & 2047;
        m = m | (bit << (11 * i));
        i = i + 1;
    }
    if c == 1 && imp_bm != 0 {
        store64(imp_bm + o, k0);
        store64(imp_bm + o + 8, k1);
        store64(imp_bm + o + 16, k2);
        store64(imp_bm + o + 24, k3);
        store64(imp_bm + o + 32, m);
    }
    return imp_bloom_bits(bloom, m);
}

// Bloom of the RLP log list in the n bytes at p into bloom (256 bytes,
// ORed). Every item the walk reads must lie inside [p, p + n).
@total @span(bloom, 256, p, n) fn imp_logs_bloom(bloom: u64, p: u64, n: u64) -> u64 {
    if rlp_list(p, wadd(p, n)) != 0 {
        return ImpErr.Bloom;
    }
    let q = rd_off;
    let end = rd_end;
    let it = 0;
    while it < 1048576 fuel 1048576 {
        if q >= end {
            return 0;
        }
        if rlp_list(q, end) != 0 {
            return ImpErr.Bloom;
        }
        let next = rd_end;
        if imp_bloom_item(bloom, p, n, rd_off, next, 20) != 0 || rlp_list(rd_end, next) != 0 {
            return ImpErr.Bloom;
        }
        let t = rd_off;
        let te = rd_end;
        let j = 0;
        while j < 1048576 fuel 1048576 {
            if t >= te {
                break;
            }
            if imp_bloom_item(bloom, p, n, t, te, 32) != 0 {
                return ImpErr.Bloom;
            }
            t = rd_end;
            j = j + 1;
        }
        q = next;
        it = it + 1;
    }
    return ImpErr.Bloom;
}

// Reads the k-byte (20 or 32) string at t (ending by lim) and ORs its bloom
// bits into bloom; it must lie inside the n bytes at p.
@total @span(bloom, 256, p, n) @pre(k <= 32) fn imp_bloom_item(bloom: u64, p: u64, n: u64, t: u64, lim: u64, k: u64) -> u64 {
    if rlp_fixed(t, lim, k) != 0 || rd_off < p {
        return ImpErr.Bloom;
    }
    let o = rd_off - p;
    if o > 1099511627776 || o + 32 > n {
        if k == 20 && o <= 1099511627776 && o + 20 <= n {
            return imp_bloom_add(bloom, p + o, 20);
        }
        return ImpErr.Bloom;
    }
    return imp_bloom_add(bloom, p + o, k);
}

// Receipt for tx k into the trie: 2718 type byte (not legacy), then
// rlp([status, cumulative gas, bloom, logs]); ORs its bloom into imp_bloom.
var imp_nologs: u64;

// imp_nologs and the buffers made with it, on first use.
@total @once fn imp_nologs_once() -> u64 {
    if imp_nologs == 0 {
        imp_nologs = nd_alloc(8);
        if imp_nologs != 0 {
            store8(imp_nologs, 0xc0);
        }
    }
    return 0;
}

// The receipt tail imp_receipt_put encodes: the worker's (imp_px_rt), else
// the handler's when if_logs is its list (if_rtail), else 0.
@total fn imp_rt_pick() -> u64 {
    if imp_px_rt != 0 {
        return imp_px_rt;
    }
    if imp_px_rb == 0 && if_rtail != 0 && if_logs == wadd(if_rtail, 267) {
        return if_rtail;
    }
    return 0;
}

// exec's log list of the transaction just run: if_logs and if_logs_len are
// set together (node/handler.tl's list, or imp_receipt_put's imp_nologs).
@trusted("if_logs and if_logs_len are set together by the handler (its log list, mapped for the block) or imp_receipt_put (imp_nologs, 1 byte); halts unless n is if_logs_len and if_logs is set") @span(return, n) fn imp_logs_of(n: u64) -> u64 {
    if n != if_logs_len || if_logs == 0 { exit(95); }
    return if_logs;
}

// The receipt tail rt (imp_rt_pick: a worker's imp_px_rt or the handler's
// if_rtail, each an 8-byte length then that many bytes) into the trie.
@trusted("rt is imp_rt_pick's: imp_px_rt (imp_px_bloom's record) or if_rtail (node/handler.tl), each a u64 length then that many bytes, the bloom string (259 bytes) first") fn imp_rt_put(typ: u64, k: u64, ok: u64, cum: u64, rt: u64) -> u64 {
    return imp_receipt_tail(typ, k, ok, cum, rt + 8, load64(rt), imp_bloom_m());
}

fn imp_receipt_put(t: u64, k: u64, cum: u64) -> u64 {
    // An empty if_logs (no bytes) means no logs: the RLP empty list.
    if if_logs_len == 0 {
        imp_nologs_once();
        if_logs = imp_nologs;
        if_logs_len = 1;
    }
    let typ = dec_txl_rtype(t);  // a transaction kept as its bytes too (codec.tl)
    if imp_rq_on == 1 {
        imp_px_rt = 0;
        imp_px_rb = 0;
        return imp_rq_put(typ, cum);
    }
    let rt = imp_rt_pick();
    if rt != 0 {
        // the worker's bloom and RLP (imp_px_bloom), or the handler's (if_rtail)
        imp_px_rt = 0;
        imp_px_rb = 0;
        return imp_rt_put(typ, k, if_success, cum, rt);
    }
    let ll = if_logs_len;
    if imp_px_rb != 0 {
        mem_copy(imp_rbloom_m(), imp_px_rb, 256);    // the worker's (imp_px_bloom)
        imp_px_rb = 0;
        return imp_receipt_enc(typ, k, if_success, cum, imp_logs_of(ll), ll, imp_bloom_m(), 0);
    }
    return imp_receipt_enc(typ, k, if_success, cum, imp_logs_of(ll), ll, imp_bloom_m(), 1);
}

// Receipt k from its tail q (tl bytes, imp_px_bloom: its bloom as an RLP
// string, then its log list) into the open trie, that bloom ORed into bloom.
@total @span(q, tl, bloom, 256) @pre(tl >= 259) fn imp_receipt_tail(typ: u64, k: u64, ok: u64, cum: u64, q: u64, tl: u64, bloom: u64) -> u64 {
    let i = 0;
    while i <= 248 fuel 32 {
        store64(bloom + i, load64(bloom + i) | load64(q + 3 + i));
        i = i + 8;
    }
    enc_init();
    enc_u64(k);
    let kl = wp;
    if typ < 256 {
        enc_byte(typ);
    }
    let sc = 2;                  // the status and cumulative gas: a byte each below 128
    if ok >= 128 {
        sc = sc + be_len(ok);
    }
    if cum >= 128 {
        sc = sc + be_len(cum);
    }
    enc_hdr(0xc0, sc + tl);
    enc_u64(ok);
    enc_u64(cum);
    let vl = wsub(wp, kl);
    // the header from wb, the tail in place (trie_put2: one value, not joined first)
    if trie_put2(enc_at(0, kl), kl, enc_at(kl, vl), vl, q, tl) != IfRes.Ok {
        return ImpErr.UnavTrie;
    }
    return 0;
}

// Receipt k (typ: its 2718 type byte, 256 legacy; status ok, cumulative gas
// cum, RLP log list logs of ll bytes) into the open trie, its bloom ORed
// into bloom; with lb 0 its bloom is already in imp_rbloom.
@total @span(logs, ll, bloom, 256) fn imp_receipt_enc(typ: u64, k: u64, ok: u64, cum: u64, logs: u64, ll: u64, bloom: u64, lb: u64) -> u64 {
    let rb = imp_rbloom_m();
    let i = 0;
    if lb == 1 {
        while i <= 248 fuel 32 {
            store64(rb + i, 0);
            i = i + 8;
        }
        if imp_logs_bloom(rb, logs, ll) != 0 {
            return ImpErr.Bloom;
        }
    }
    i = 0;
    while i <= 248 fuel 32 {
        store64(bloom + i, load64(bloom + i) | load64(rb + i));
        i = i + 8;
    }
    enc_init();
    enc_u64(k);
    let kl = wp;
    if typ < 256 {
        enc_byte(typ);
    }
    let s = enc_list_begin();
    enc_u64(ok);
    enc_u64(cum);
    enc_str(rb, 256);
    enc_copy(logs, ll);
    enc_list_end(s);
    let vl = wsub(wp, kl);
    if trie_put(enc_at(0, kl), kl, enc_at(kl, vl), vl) != IfRes.Ok {
        return ImpErr.UnavTrie;
    }
    return 0;
}

// Receipts checked by the roots verifier (store/trie_async.tl, set with
// its D line or TL_PARX's): imp_receipt_put stages each block's receipts
// here instead of hashing them, and drivers/node_follow.tl ships them with
// the block's state records; the verifier builds the receipts trie and the
// bloom and compares both with the header's. The committer then neither
// encodes, hashes nor blooms a receipt. Entries: type (256 legacy), status,
// cumulative gas, log list bytes, the log list (8-aligned).
const IMP_RQ_CAP = 268435456;   // a block's entries (virtual; touched as used)
var imp_rq: u64;
var imp_rq_on: u64;          // this block's receipts are staged (imp_rq, not building)
var imp_rq_dis: u64;         // TL_DRCPT (default 1; imp_px_init): 0 keeps the receipts on the committer
var imp_rq_k: [u8; 16] = "TL_DRCPT=";
var imp_rq_buf: u64;
var imp_rq_n: u64;           // bytes this block
var imp_rq_cnt: u64;         // receipts this block

// The staging buffer: imp_rq_start's mapping, node/pipe.tl's, or a
// sequence's ring slot (drivers/node_build.tl nbk_rq), IMP_RQ_CAP bytes each.
@span(return, IMP_RQ_CAP) fn imp_rq_m() -> u64 {
    if imp_rq_buf == 0 { exit(95); }
    return imp_rq_buf;
}

fn imp_rq_put(typ: u64, cum: u64) -> u64 {
    let ll = if_logs_len;
    if ll > IMP_RQ_CAP {
        return ImpErr.UnavTrie;
    }
    let need = 32 + (ll + 7) / 8 * 8;
    let n0 = imp_rq_n;
    if n0 >= IMP_RQ_CAP || need > IMP_RQ_CAP - n0 {
        return ImpErr.UnavTrie;
    }
    let b = imp_rq_m();
    if n0 > IMP_RQ_CAP - 32 {
        return ImpErr.UnavTrie;
    }
    store64(b + n0, typ);
    let o8 = n0 + 8;
    let o16 = n0 + 16;
    let o24 = n0 + 24;
    store64(b + o8, if_success);
    store64(b + o16, cum);
    store64(b + o24, ll);
    mem_copy(b + (n0 + 32), if_logs, ll);
    imp_rq_n = n0 + need;
    imp_rq_cnt = wadd(imp_rq_cnt, 1);
    return 0;
}

// Turns the staging on (the verifier runs) unless TL_DRCPT=0: 1 when it is.
@total fn imp_rq_start() -> u64 {
    if imp_rq_dis == 0 {
        return 0;
    }
    if imp_rq_buf == 0 {
        imp_rq_buf = nd_mmap(IMP_RQ_CAP);
        nd_pool_note(imp_rq_buf, IMP_RQ_CAP, ND_P_IMP_RQ_BUF);
    }
    imp_rq = 1;
    imp_rq_n = 0;
    imp_rq_cnt = 0;
    return 1;
}

// The verifier: the receipts root and bloom of cnt entries at p into
// root32 and bloom (256): 0, else an error.
@trusted("walks the cnt entries imp_rq_put staged at p (type, status, cumulative gas, log list length, the list padded to 8), which its callers (node/pipe.tl, drivers/node_build.tl, store/trie_async.tl) keep inside the buffer the entries were staged or copied to; root32 and bloom are their 32- and 256-byte outputs") fn imp_rq_roots(p: u64, cnt: u64, root32: RcptRoot, bloom: u64) -> u64 {
    let i = 0;
    while i < 256 fuel 32 {
        store64(bloom + i, 0);
        i = i + 8;
    }
    if trie_begin() != IfRes.Ok {
        return ImpErr.UnavTrie;
    }
    let k = 0;
    let e = 0;
    while k < cnt fuel 1048576 {
        let ll = load64(p + 24);
        if e == 0 {
            e = imp_receipt_enc(load64(p), k, load64(p + 8), load64(p + 16), p + 32, ll, bloom, 1);
        }
        p = p + 32 + (ll + 7) / 8 * 8;
        k = k + 1;
    }
    if trie_root(root32) != IfRes.Ok {
        return ImpErr.UnavTrie;
    }
    return e;
}


// Receipts kept for the RPC (node/rpc.tl sets imp_keep and allocates the
// buffers): per executed tx k, 32 bytes at imp_kept + 32 k (status,
// cumulative gas, gas used, offset of its log list in imp_kept_logs) and
// the receipt's RLP log list appended to imp_kept_logs. imp_kept_num is
// the executing block's number + 1, imp_kept_n its txs kept so far;
// imp_kept_over: the log lists outgrew IMP_KEPT_CAP (none kept).
const IMP_KEPT_CAP = 67108864;
var imp_keep: u64;
var imp_kept: u64;
var imp_kept_logs: u64;
var imp_kept_n: u64;
var imp_kept_used: u64;
var imp_kept_over: u64;
var imp_kept_num: BlockNum;

// node/rpc.tl's mappings (span globals: nd_mmap of these sizes, 0 before;
// imp_keep_tx maps them on first use where rpc.tl did not).
const IMP_KEPT_REC = 2097152;   // IMP_MAX_TX * 32
@span(return, IMP_KEPT_REC) fn imp_kept_m() -> u64 {
    if imp_kept == 0 {
        imp_kept = nd_mmap(IMP_KEPT_REC);
    }
    if imp_kept == 0 { exit(95); }
    return imp_kept;
}
@span(return, IMP_KEPT_CAP) fn imp_kept_logs_m() -> u64 {
    if imp_kept_logs == 0 {
        imp_kept_logs = nd_mmap(IMP_KEPT_CAP);
        nd_pool_note(imp_kept_logs, IMP_KEPT_CAP, ND_P_IMP_KEPT_LOGS);
    }
    if imp_kept_logs == 0 { exit(95); }
    return imp_kept_logs;
}

fn imp_keep_tx(k: u64) -> u64 {
    if k >= IMP_MAX_TX {
        rt_fatal(97);            // past a block's transactions
        return 0;
    }
    let r = imp_kept_m() + k * 32;
    store64(r, if_success);
    store64(r + 8, imp_gas_sum);
    store64(r + 16, if_gas_used);
    let u = imp_kept_used;
    store64(r + 24, u);
    let ll = if_logs_len;
    if u > IMP_KEPT_CAP || ll > IMP_KEPT_CAP - u {
        imp_kept_over = 1;
    } else {
        mem_copy(imp_kept_logs_m() + u, if_logs, ll);
        imp_kept_used = u + ll;
    }
    imp_kept_n = k + 1;
    return 0;
}

// ---- Tempo system transactions --------------------------------------------
// crates/primitives/src/transaction/envelope.rs: a system tx is a legacy tx
// signed with TEMPO_SYSTEM_TX_SIGNATURE (r = 0, s = 0, even y parity); it
// recovers to TEMPO_SYSTEM_TX_SENDER (0x0). Before T4 every block ends with
// exactly SYSTEM_TX_COUNT (1) of them, the subblocks metadata tx to 0x0
// (chainspec SYSTEM_TX_ADDRESSES); from T4 there are none.

// y parity of a legacy v (27/28 or EIP-155 35 + 2 chain + parity); 2 = bad.
@total fn imp_lg_parity(v: u64) -> u64 {
    if v == 27 {
        return 0;
    }
    if v == 28 {
        return 1;
    }
    if v >= 35 {
        return (v - 35) % 2;
    }
    return 2;
}

// TempoTxEnvelope::is_system_tx.
@insns(95) @total @bound(IMP_STEP_COST) fn imp_is_system(t: u64) -> u64 {
    if TxType(pool_o(t)) != TxType.Legacy {
        return 0;
    }
    let c = pool_v(t);
    if pool_l(fld(c, LG_R)) != 0 || pool_l(fld(c, LG_S)) != 0 {
        return 0;
    }
    if imp_lg_parity(pool_v(fld(c, LG_V))) != 0 {
        return 0;
    }
    return 1;
}

// TempoTxEnvelope::is_valid_system_tx(chain_id): gas price, gas limit,
// value and nonce zero, and an EIP-155 chain id equal to the chain's.
@total fn imp_valid_system(t: u64) -> u64 {
    let c = pool_v(t);
    if pool_l(fld(c, LG_GAS_PRICE)) != 0 || pool_v(fld(c, LG_GAS)) != 0 {
        return 0;
    }
    if pool_l(fld(c, LG_VALUE)) != 0 || pool_v(fld(c, LG_NONCE)) != 0 {
        return 0;
    }
    let v = pool_v(fld(c, LG_V));
    if v < 35 || (v - 35) / 2 != imp_chain {
        return 0;
    }
    return 1;
}

// tx.to().unwrap_or_default() is the zero address (a create counts too).
@total fn imp_to_zero(t: u64) -> u64 {
    let f = fld(pool_v(t), LG_TO);
    if pool_p(f) == 0 {
        return 1;
    }
    return imp_zero(pool_span(f, 20), 20);
}

@total fn imp_is_create(t: u64) -> u64 {
    let f = fld(pool_v(t), LG_TO);
    if pool_p(f) == 0 {
        return 1;
    }
    return 0;
}

// TempoConsensus::validate_block_pre_execution (crates/evm/src/consensus):
// every system tx is valid; the last expected_count txs hold exactly
// expected_count system txs, addressed in SYSTEM_TX_ADDRESSES order.
@halts("unreviewed") fn imp_pre_execution(blk: u64) -> u64 {
    let hdr = fld(blk, 0);
    let txs = fld(blk, B_TXS);
    let n = pool_l(txs);
    if n > IMP_MAX_TX {
        rt_fatal(97);            // more transactions than a block holds (the loop's fuel)
        return ImpErr.SystemTx;
    }
    let sys = imp_sys_m();
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        if load8(sys + k) == 1 && imp_valid_system(wadd(pool_v(txs), k)) == 0 {
            return ImpErr.SystemTx;
        }
        k = k + 1;
    }
    let expected = SYSTEM_TX_COUNT;
    if hf_at(imp_hf_at(imp_u(hdr, I_TIMESTAMP)), Hardfork.T4) {
        expected = 0;
    }
    let from = 0;
    if n > expected {
        from = n - expected;
    }
    let seen = 0;
    k = from;
    while k < n fuel IMP_MAX_TX {
        if load8(sys + k) == 1 {
            if imp_to_zero(wadd(pool_v(txs), k)) == 0 {
                return ImpErr.SystemTx;
            }
            seen = wadd(seen, 1);
        }
        k = k + 1;
    }
    if seen != expected {
        return ImpErr.SystemTx;
    }
    return 0;
}

// Vec<SubBlockMetadata> (crates/primitives/src/subblock.rs, RlpDecodable):
// a list of [version u8 = 1, validator B256, fee_recipient Address,
// signature Bytes], each item's payload consumed exactly. 0 when it
// decodes and ends at lim.
@total fn imp_subblocks_metadata(p: u64, lim: u64) -> u64 {
    if rlp_list(p, lim) != 0 {
        return 1;
    }
    if rd_end != lim {
        return 1;
    }
    let q = rd_off;
    let end = rd_end;
    let it = 0;
    while q < end && it < 1048576 fuel 1048576 {
        it = it + 1;
        if rlp_list(q, end) != 0 {
            return 1;
        }
        let next = rd_end;
        let ie = rd_end;
        if rlp_uint(rd_off, ie, 1) != 0 || rd_val != 1 {
            return 1;
        }
        if rlp_fixed(rd_end, ie, 32) != 0 {
            return 1;
        }
        if rlp_fixed(rd_end, ie, 20) != 0 {
            return 1;
        }
        if rlp_str(rd_end, ie) != 0 {
            return 1;
        }
        if rd_end != ie {
            return 1;
        }
        q = next;
    }
    if q < end {
        return 1;                // past the loop's fuel: more items than a block holds
    }
    return 0;
}

// TempoBlockExecutor::validate_system_tx: only the subblocks metadata tx
// (to 0x0) exists, it is disabled from T4, and its input is the RLP
// metadata list followed by the block number as a 32-byte big-endian word.
@total fn imp_validate_system_tx(t: u64, hdr: u64) -> u64 {
    if imp_to_zero(t) == 0 {
        return ImpErr.SystemTx;
    }
    if hf_at(imp_hf_at(imp_u(hdr, I_TIMESTAMP)), Hardfork.T4) {
        return ImpErr.SystemTx;
    }
    let d = fld(pool_v(t), LG_DATA);
    let len = pool_l(d);
    if len < 32 {
        return ImpErr.SystemTx;
    }
    let a = pool_span(d, len);
    let base = len - 32;
    let num = imp_u(hdr, I_NUMBER);
    let i = 0;
    while i < 32 fuel 32 {
        let want = 0;
        if i >= 24 {
            want = (num >> ((31 - i) * 8)) & 255;
        }
        let o = base + i;
        if o >= len {
            return ImpErr.SystemTx;
        }
        if load8(a + o) != want {
            return ImpErr.SystemTx;
        }
        i = i + 1;
    }
    if imp_subblocks_metadata(a, wadd(a, base)) != 0 {
        return ImpErr.SystemTx;
    }
    return 0;
}

// Executes a validated system tx (handler/config.rs execute_legacy,
// PreparedLegacy::System): a system call from 0x0 to its target with
// SYSTEM_CALL_GAS_LIMIT that must succeed; gas used, refunds and the
// receipt's gas are 0, and a call into an account without code changes no
// state (the zero address has no code and no balance on Tempo). A target
// with code needs the EVM's system call: ImpErr.UnavExec until the exec lane has one.
@ensures(if_gas_used == 0 && if_success == 1 when result == 0)
@total fn imp_exec_system_tx(t: u64) -> u64 {
    // it reads the node state: the block's batched writes go first
    if tp_bat_flush() != IfRes.Ok {
        return ImpErr.UnavExec;
    }
    if imp_is_create(t) == 1 {
        return ImpErr.SystemTx;   // SystemTransactionMustBeCall
    }
    let ch = imp_tmp_m();
    let s = tp_if_account(pool_span(fld(pool_v(t), LG_TO), 20), imp_bal_m(), ch);
    if s == IfRes.Ok && mem_eq(ch, imp_ehash_m(), 32) == 0 {
        return ImpErr.UnavExec;
    }
    if_success = 1;
    if_gas_used = 0;
    if_logs = 0;
    if_logs_len = 0;
    return 0;
}



// ---- payment lane and block sections --------------------------------------
// crates/evm/src/block.rs TempoBlockExecutor: every non-system tx is
// classified as a payment (is_payment: v1 before T5, v2 from T5, v3 from
// T15, crates/primitives envelope.rs) and walks the BlockSection machine:
// StartOfBlock/NonShared while its gas fits non_shared_gas_left (gas limit -
// shared gas limit) and, unless a payment, non_payment_gas_left (the header's
// general gas limit); otherwise it and every later tx land in GasIncentive.
// System txs end the block (System). From T4 the shared gas limit is 0, so
// finish rejects a block with any incentive gas ("incentive gas limit
// exceeded"); before T4 the incentive section is valid.
enum ImpSec {
    Start,
    Nonshared,
    Incentive,
    System,
}
const MAX_PAYMENT_TRAILING = 32;        // tip20.rs MAX_PAYMENT_TRAILING_BYTES (T15+)
const MAX_PAYMENT_CALLDATA = 2048;      // tip20_channel_reserve.rs MAX_PAYMENT_CALLDATA_LEN
const KEY_AUTH_MAX_RLP = 1024;          // envelope.rs KEY_AUTHORIZATION_MAX_RLP_LEN
var imp_section: ImpSec;
var imp_nonshared_left: u64;
var imp_nonpay_left: u64;
var imp_incentive_gas: Gas;
// Per block (the last one executed) and running totals over every block
// that reached execution, for the drivers' lane summary.
var imp_blk_pay: u64;
var imp_blk_nonpay: u64;
var imp_blk_np_gas: Gas;
var imp_blk_pay_gas: Gas;
var imp_lane_pay: u64;
var imp_lane_nonpay: u64;
var imp_lane_sys: u64;
var imp_lane_np_gas_max: Gas;
var imp_lane_incentive: u64;  // blocks that used the incentive section
var imp_dkg_checked: u64;     // T15 boundary outcomes compared and matched
var imp_fr_checked: u64;      // T14+ blocks whose beneficiary matched their proposer's fee recipient
var imp_fr: [u8; 32];         // imp_benef_check: the proposer's fee recipient (20)

// 20 bytes at a start with the TIP-20 prefix 0x20c0 || 10 zero bytes
// (a word and two bytes: a fixed cost).
@total @span(a, 12) fn imp_is_tip20(a: u64) -> u64 {
    return load8(a) == 0x20 && load8(a + 1) == 0xc0 && (load64(a + 2) | load8(a + 10) | load8(a + 11)) == 0;
}

// TIP20_CHANNEL_RESERVE_ADDRESS 0x4d50500000000000000000000000000000000000.
@total @span(a, 20) fn imp_is_chan(a: u64) -> u64 {
    return load8(a) == 0x4d && load8(a + 1) == 0x50 && load8(a + 2) == 0x50 && (load64(a + 3) | load64(a + 11) | load8(a + 19)) == 0;
}

// 1 when the n bytes at a (at most 32: part of an ABI word) are zero, else
// 0: imp_zero's, with a bound the cost analysis sees.
@total @span(a, n) @pre(n <= 32) fn imp_zero_w(a: u64, n: u64) -> u64 {
    let i = 0;
    let d = 0;
    while i < n fuel 32 {
        d = d | load8(a + i);
        i = i + 1;
    }
    return d == 0;
}

// tip20.rs is_static_call: the selector, then exactly size bytes of static
// arguments and at most maxtr trailing bytes.
@total @span(p, 4) fn imp_static_call(p: u64, n: u64, sel: u64, size: u64, maxtr: u64) -> u64 {
    if n < 4 {
        return 0;
    }
    let m = n - 4;
    if m < size {
        return 0;
    }
    if m - size > maxtr {
        return 0;
    }
    if hd_get32be(p) != sel {
        return 0;
    }
    return 1;
}

// ITIP20Calls::is_payment (PaymentSlotsKind::from_calldata).
@total @span(p, 4) fn imp_tip20_payment(p: u64, n: u64, maxtr: u64) -> u64 {
    if n < 4 {
        return 0;
    }
    let s = hd_get32be(p);
    let size = 0;
    if s == 0xa9059cbb || s == 0x095ea7b3 || s == 0x40c10f19 || s == 0x38f23b0b {
        size = 64;    // transfer, approve, mint, burnWithMemo
    } else if s == 0x95777d59 || s == 0x23b872dd || s == 0xe44f0b12 {
        size = 96;    // transferWithMemo, transferFrom, mintWithMemo
    } else if s == 0x929c2539 {
        size = 128;   // transferFromWithMemo
    } else if s == 0x42966c68 {
        size = 32;    // burn
    } else {
        return 0;
    }
    return imp_static_call(p, n, s, size, maxtr);
}

// Word w of the arguments at q (after the selector) has its first z bytes zero.
// Word w of the arguments after the 4-byte selector at q[0..m].
@total @span(q, m) @pre(w <= 9 && z <= 24) fn imp_word_ok(q: u64, m: u64, w: u64, z: u64) -> u64 {
    let o = 4 + 32 * w;
    if o >= m || m - o < 32 {
        return 0;                // (callers check the head words are there first)
    }
    return imp_zero_w(q + o, z);
}

// ITIP20ChannelReserve settle / close: alloy's abi_decode_validate (not
// strict: any in-bounds offset, trailing bytes and padding allowed; types
// checked: address words with 12 zero bytes, uint96 with 20), calldata at
// most MAX_PAYMENT_CALLDATA bytes, and a signature that decodes as a
// PrimitiveSignature. namt is the number of uint96 words after the
// 7-word descriptor.
@span(p, n) fn imp_chan_dynamic(p: u64, n: u64, namt: u64) -> u64 {
    if n > MAX_PAYMENT_CALLDATA || n < 4 {
        return 0;
    }
    let m = n - 4;               // the arguments: p[4..n]
    if namt > 2 {
        return 0;
    }
    let head = 7 + namt + 1;
    if m < 32 * head {
        return 0;
    }
    // ChannelDescriptor { payer, payee, operator, token, salt, authorizedSigner, expiringNonceHash }
    if imp_word_ok(p, n, 0, 12) == 0 || imp_word_ok(p, n, 1, 12) == 0 || imp_word_ok(p, n, 2, 12) == 0 {
        return 0;
    }
    if imp_word_ok(p, n, 3, 12) == 0 || imp_word_ok(p, n, 5, 12) == 0 {
        return 0;
    }
    let k = 0;
    while k < namt fuel 2 {
        if imp_word_ok(p, n, 7 + k, 20) == 0 {
            return 0;
        }
        k = k + 1;
    }
    let ow = 7 + namt;
    if imp_word_ok(p, n, ow, 24) == 0 {
        return 0;
    }
    let oo = 4 + 32 * ow + 24;
    if oo >= n || n - oo < 8 {
        return 0;
    }
    let off = np_be(p + oo, 8);
    if off > m {
        return 0;
    }
    let rest = m - off;
    if rest < 32 {
        return 0;
    }
    let zo = 4 + off;
    if zo >= n || n - zo < 32 {
        return 0;
    }
    if imp_zero_w(p + zo, 24) == 0 {
        return 0;
    }
    let lo = zo + 24;
    if lo >= n || n - lo < 8 {
        return 0;
    }
    let len = np_be(p + lo, 8);
    if len > rest - 32 {
        return 0;
    }
    let so = zo + 32;
    if so > n {
        return 0;
    }
    if len > n - so {
        return 0;
    }
    if sig_prim_ok(mem_sl(p, n, so, len), len) == 0 {
        return 0;
    }
    return 1;
}

// PrimitiveSignature::from_bytes(sig).is_ok(), keeping sig.tl's globals.
@total @span(a, n) fn sig_prim_ok(a: u64, n: u64) -> u64 {
    let t0 = sg_prim; let t1 = sg_r; let t2 = sg_s; let t3 = sg_v; let t4 = sg_par;
    let t5 = sg_x; let t6 = sg_y; let t7 = sg_pre; let t8 = sg_wa; let t9 = sg_wa_len;
    let e = sig_prim(a, n);
    sg_prim = t0; sg_r = t1; sg_s = t2; sg_v = t3; sg_par = t4;
    sg_x = t5; sg_y = t6; sg_pre = t7; sg_wa = t8; sg_wa_len = t9;
    if e != 0 {
        return 0;
    }
    return 1;
}

// ITIP20ChannelReserveCalls::is_payment_with_valid_signature, but for a
// settle (namt 1) or a close (namt 2): 2 + namt, whose answer is
// imp_chan_dynamic(p, n, namt)'s (imp_tip1045_call).
@span(p, n) fn imp_chan_pre(p: u64, n: u64, maxtr: u64) -> u64 {
    if n < 4 {
        return 0;
    }
    let s = hd_get32be(p);
    if s == 0xedc53b00 {
        return imp_static_call(p, n, s, 192, maxtr);     // open
    }
    if s == 0xdc48471e {
        return imp_static_call(p, n, s, 256, maxtr);     // topUp
    }
    if s == 0x675402e5 || s == 0x41e2c664 {
        return imp_static_call(p, n, s, 224, maxtr);     // requestClose, withdraw
    }
    if s == 0x97fb5104 {
        return 3;                                        // settle
    }
    if s == 0x73b57f74 {
        return 4;                                        // close
    }
    return 0;
}

// envelope.rs is_tip1045_call: to (an OPTFIX/FIX slot, absent for a create)
// and its input (a BYTES slot).
fn imp_tip1045_call(to: u64, inp: u64, maxtr: u64) -> u64 {
    let k = imp_tip1045_pre(to, inp, maxtr);
    if k < 2 {
        return k;
    }
    let n = pool_l(inp);
    return imp_chan_dynamic(pool_span(inp, n), n, k - 2);
}

// imp_tip1045_call's answer, but for a payment channel's settle or close:
// 2 + namt (imp_chan_pre), whose answer is imp_chan_dynamic's. Its cost is
// bounded by a constant (node/enc_bnd.tl eb_paym checks those calls last).
fn imp_tip1045_pre(to: u64, inp: u64, maxtr: u64) -> u64 {
    if pool_p(to) == 0 {
        return 0;
    }
    let a = pool_span(to, 20);
    let n = pool_l(inp);
    if n < 4 {
        return 0;                // (both answer 0 for a call without a selector)
    }
    if imp_is_tip20(a) == 1 {
        return imp_tip20_payment(pool_span(inp, n), n, maxtr);
    }
    if imp_is_chan(a) == 1 {
        return imp_chan_pre(pool_span(inp, n), n, maxtr);
    }
    return 0;
}

@total fn imp_to_tip20(to: u64) -> u64 {
    if pool_p(to) == 0 {
        return 0;
    }
    return imp_is_tip20(pool_span(to, 20));
}

// TempoBlockExecutor::is_payment for tx slot t under fork hf.
fn imp_is_payment(t: u64, hf: Hardfork) -> u64 {
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    // (to, input, access list, 7702 authorization list) field indexes
    let ito = 3;
    let iin = 5;
    let ial = 0;
    let iau = 0;
    if ty == TxType.Eip2930 {
        ito = 4; iin = 6; ial = 7;
    } else if ty == TxType.Eip1559 {
        ito = 5; iin = 7; ial = 8;
    } else if ty == TxType.Eip7702 {
        ito = 5; iin = 7; ial = 8; iau = 9;
    }
    if hf_before(hf, Hardfork.T5) {
        // is_payment_v1: the TIP-20 prefix on to; every call for a 0x76 tx.
        if ty == TxType.Tempo {
            let cs = fld(c, 4);
            let nc = pool_l(cs);
            if nc > IMP_MAX_TX {
                rt_fatal(97);    // more calls than the loop's fuel
                return 0;
            }
            let k = 0;
            while k < nc fuel IMP_MAX_TX {
                if imp_to_tip20(fld(wadd(pool_v(cs), k), 0)) == 0 {
                    return 0;
                }
                k = k + 1;
            }
            return 1;
        }
        return imp_to_tip20(fld(c, ito));
    }
    let maxtr = 0;
    if hf_at(hf, Hardfork.T15) {
        maxtr = MAX_PAYMENT_TRAILING;
    }
    if ty == TxType.Tempo {
        let cs = fld(c, 4);
        let nc = pool_l(cs);
        if nc == 0 || pool_l(fld(c, 5)) != 0 || pool_l(fld(c, T_AUTHS)) != 0 {
            return 0;
        }
        if nc > IMP_MAX_TX {
            rt_fatal(97);        // more calls than the loop's fuel
            return 0;
        }
        let ka = fld(c, T_KEYAUTH);
        if pool_p(ka) == 1 {
            enc_init();
            enc_field(DEC_DEP, ka);
            if wp > KEY_AUTH_MAX_RLP {
                return 0;
            }
        }
        let k = 0;
        while k < nc fuel IMP_MAX_TX {
            let call = wadd(pool_v(cs), k);
            if imp_tip1045_call(fld(call, 0), fld(call, 2), maxtr) == 0 {
                return 0;
            }
            k = k + 1;
        }
        return 1;
    }
    if ial != 0 && pool_l(fld(c, ial)) != 0 {
        return 0;
    }
    if iau != 0 && pool_l(fld(c, iau)) != 0 {
        return 0;
    }
    return imp_tip1045_call(fld(c, ito), fld(c, iin), maxtr);
}

// The gas limit field of decoded tx t.
@insns(50) @total @bound(IMP_STEP_COST) fn imp_tx_gaslim(t: u64) -> u64 {
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    if ty == TxType.Legacy {
        return pool_v(fld(c, 2));
    }
    if ty == TxType.Eip2930 || ty == TxType.Tempo {
        return pool_v(fld(c, 3));
    }
    return pool_v(fld(c, 4));
}

// validate_transaction_gas_limit (evm2 crates/evm2/src/block/ethereum/mod.rs
// EthBlockExecutor, which tempo's TempoBlockExecutor runs before every tx):
// tx t's gas limit must not exceed the block's gas limit gl less the gas
// the block's earlier txs used (used: their cumulative receipt gas; Tempo
// runs without EIP-8037's split block gas). evm2 caps the gas limit at the
// fork's per-tx cap first; a gas limit over that cap is invalid in the
// handler anyway (validate_tx_gas_limit_cap), so the block's verdict is the
// same without it. A tx the committer keeps as its bytes (FieldKind.TxL: TL_PARX's
// workers decode it) has its gas limit read from them (codec.tl
// dec_txl_gaslim). 1 when it fits.
@ensures(result <= 1)
@ensures(used <= gl when result != 0)
fn imp_tx_gas_fits(t: u64, gl: Gas, used: Gas) -> u64 {
    if used > gl {
        return 0;
    }
    let lim: Gas = 0;
    if pool_k(t) == FieldKind.TxL {
        lim = dec_txl_gaslim(t);
    } else {
        lim = imp_tx_gaslim(t);
    }
    return lim <= gl - used;
}

@ensures(result == 0 && imp_section == ImpSec.Start && imp_incentive_gas == 0 && imp_blk_pay == 0 && imp_blk_nonpay == 0 && imp_blk_np_gas == 0 && imp_blk_pay_gas == 0)
@modifies(imp_section, imp_nonshared_left, imp_nonpay_left, imp_incentive_gas, imp_blk_pay, imp_blk_nonpay, imp_blk_np_gas, imp_blk_pay_gas)
@total @bound(IMP_STEP_COST) fn imp_lanes_begin(hdr: u64) -> u64 {
    imp_section = ImpSec.Start;
    let gl = imp_u(hdr, I_GAS_LIMIT);
    let sh = pool_v(fld(hdr, H_SHARED_GAS));
    imp_nonshared_left = 0;
    if gl > sh {
        imp_nonshared_left = gl - sh;
    }
    imp_nonpay_left = pool_v(fld(hdr, H_GENERAL_GAS));
    imp_incentive_gas = 0;
    imp_blk_pay = 0;
    imp_blk_nonpay = 0;
    imp_blk_np_gas = 0;
    imp_blk_pay_gas = 0;
    return 0;
}

// next_section + record_committed_tx for a committed non-system tx of g gas.
@ensures(result == 0 && imp_section != ImpSec.Start)
@modifies(imp_section, imp_nonshared_left, imp_nonpay_left, imp_incentive_gas, imp_blk_pay, imp_blk_nonpay, imp_blk_np_gas, imp_blk_pay_gas)
@total @bound(IMP_STEP_COST) fn imp_lanes_tx(pay: u64, g: u64) -> u64 {
    if imp_section == ImpSec.Start || imp_section == ImpSec.Nonshared {
        if g > imp_nonshared_left || (pay == 0 && g > imp_nonpay_left) {
            imp_section = ImpSec.Incentive;
        } else {
            imp_section = ImpSec.Nonshared;
        }
    }
    // (the section test above kept g within both budgets; gas sums stay
    // far below 2^64)
    if imp_section == ImpSec.Nonshared {
        imp_nonshared_left = wsub(imp_nonshared_left, g);
        if pay == 0 {
            imp_nonpay_left = wsub(imp_nonpay_left, g);
        }
    } else if imp_section == ImpSec.Incentive {
        imp_incentive_gas = wadd(imp_incentive_gas, g);
    }
    if pay == 1 {
        imp_blk_pay = wadd(imp_blk_pay, 1);
        imp_blk_pay_gas = wadd(imp_blk_pay_gas, g);
    } else {
        imp_blk_nonpay = wadd(imp_blk_nonpay, 1);
        imp_blk_np_gas = wadd(imp_blk_np_gas, g);
    }
    return 0;
}

// finish_with_block_access_list: ImpErr.IncentiveGas from T4 when any tx
// spilled into the incentive section. Adds the block to the lane totals.
@ensures(imp_lane_np_gas_max >= old(imp_lane_np_gas_max))
@modifies(imp_lane_pay, imp_lane_nonpay, imp_lane_sys, imp_lane_np_gas_max, imp_lane_incentive)
@total @bound(IMP_STEP_COST) fn imp_lanes_end(hf: Hardfork, nsys: u64) -> u64 {
    imp_lane_pay = wadd(imp_lane_pay, imp_blk_pay);
    imp_lane_nonpay = wadd(imp_lane_nonpay, imp_blk_nonpay);
    imp_lane_sys = wadd(imp_lane_sys, nsys);
    if imp_blk_np_gas > imp_lane_np_gas_max {
        imp_lane_np_gas_max = imp_blk_np_gas;
    }
    if imp_incentive_gas > 0 {
        imp_lane_incentive = wadd(imp_lane_incentive, 1);
    }
    if hf_at(hf, Hardfork.T4) && imp_incentive_gas > 0 {
        return ImpErr.IncentiveGas;
    }
    return 0;
}

// Runs the block's transactions through the hooks. 0 when the gas sum,
// receipts root, logs bloom and state root all match the header; U_* when a
// hook is still a stub; E_* when the block is invalid. Leaves the block's
// state open: the caller commits (0) or aborts.
var imp_trie_open: u64;

// imp_execute1, reported ImpErr.UnavCap when a capacity limit was hit on the way
// (the block is then neither valid nor invalid).
// imp_epoch_len is the chain's epoch length, set by the node that knows it
// (the validator glue reads genesis config.epochLength); exec's
// node_adapter.tl na_committee makes the CurrentCommittee system call
// (from iface.tl if_epoch_len).
var imp_epoch_len: Len;

// Build mode (imp_build = 1, node/propose.tl): the header's gas used,
// receipts root, logs bloom and state root are not compared but left in
// imp_b_gas, imp_b_rroot, imp_bloom and imp_root for the builder to seal.
// A transaction that is invalid (sender, validation, a system or subblock
// tx) leaves its index in imp_bad_tx; with imp_b_skip = 1 it is left out
// instead, as tempo's builder skips a transaction that fails to execute
// (imp_skip[k] = 1, counted in imp_n_skip): an invalid transaction returns
// before it writes, so execution goes on with the next one, its receipt
// at the next index, and the builder seals the block without the
// transactions skipped. From the first transaction that starts after
// imp_b_deadline (a CLOCK_MONOTONIC ms, 0 none) or past imp_b_maxtx
// executed (0 none), the rest are left out too (imp_b_cut: the index of
// the first, else the count): the block seals what executed so far.
// Microseconds of import.tl's own timers (imp_now_us differences): the
// build's and the parallel committer's root and loop times.
unit ImpUs;
var imp_build: u64;
var imp_bad_tx: u64;
var imp_b_gas: Gas;
var imp_b_rroot: RcptRoot;     // 32
var imp_b_root_us: ImpUs;   // the build's receipts and state roots (us)
var imp_b_skip: u64;
var imp_b_deadline: u64;
var imp_b_maxtx: u64;
var imp_b_cut: u64;
// The build's block parts (TL_BP=1, node/pr_bp.tl): while imp_bp_on is 1
// (a stream is open for the block node_propose builds now) the build's
// deadline check in imp_execute1's loop (imp_b_clock, read every 16
// transactions the build ran and only in a skipping build, so an import's
// loop is the one it was before block parts) calls pb_tick(k) at the first
// such k >= imp_bp_k, pr_sel[0..k) having executed or been left out; pb_tick
// sets the next imp_bp_k. Every other build links node/pr_bp_none.tl's
// no-op (imp_bp_on stays 0).
var imp_bp_on: u64;
var imp_bp_k: u64;

// The build's deadline check's clock (ms), a block parts tick first.
fn imp_b_clock(k: u64) -> Millis {
    if imp_bp_on == 1 && k >= imp_bp_k {
        pb_tick(k);
    }
    return imp_now_ms();
}
// Deferred sealing (drivers/node_build.tl SEAL=1, a sealer process): the
// build stages its receipts (imp_rq, at a buffer the caller sets) and
// computes neither the receipts trie, the state root nor the transactions
// root; the sealer applies the block's write set to its own copy of the
// state and computes them. The header the build seals is provisional (zero
// roots), and so is its digest, which never leaves this process: the
// parent hash of the next block is the sealer's once it is known
// (imp_b_preal, else 0), and until then a block that reads it (BLOCKHASH
// of its parent, or the EIP-2935 history contract) fails as unavailable
// (if_bh_miss: exec/node_adapter.tl na_bh_guard) and the caller builds it
// again with the real hash. Provisional hashes never enter the BLOCKHASH
// ring.
var imp_b_defer: u64;
var imp_b_preal: u64;     // 32: the real hash of the parent, 0 not yet known
var imp_skip: u64;        // 1 byte per tx
var imp_n_skip: u64;
var imp_clk: u64;         // 16

// The monotonic clock in ms: imp_now_us / 1000, the same floor as
// seconds * 1000 + ns / 10^6.
@bound(IMP_STEP_COST) @total fn imp_now_ms() -> Millis {
    return imp_now_us() / 1000;
}

// The import's world seam (tl0c/det.tl): its clocks and instruction counter,
// the TL_PAR workers' process primitives (kill, wait4, futex, clone,
// setpgid, barrier, parent-death signal, affinity), stderr, the environment
// and the critical-path profile's file.
world import_os {
    clock: imp_now_us, imp_ins_now, imp_px_clkc, cr_now, cr_slowdown;
    spawn: px_kill, pr_fx_end, imp_px_futex, imp_px_proc, imp_wm_alive, imp_px_pdone, imp_px_bar, imp_pdeath, imp_px_reap, imp_px_waitall, imp_rc_pin;
    out: imp_pxs_oflush;
    env: imp_env_read;
    disk: cr_open, cr_wr, cr_write;
}
// The monotonic clock in us (the parallel import's timings too).
@bound(IMP_STEP_COST) @trusted("clock_gettime(2) (CLOCK_MONOTONIC) into imp_clk, the 16-byte arena block imp_init allocates (the arena never frees), read back as us") fn imp_now_us() -> u64 {
    syscall6(228, 1, imp_clk, 0, 0, 0, 0);
    return load64(imp_clk) * 1000000 + load64(imp_clk + 8) / 1000;
}

// The offline builder's instruction counter (drivers/node_build.tl, its
// tenth argument 1: perf_event_open(2) of instructions:u for this thread):
// its fd + 1, 0 none. imp_ins_now reads it (0 without one); imp_b_root_ins
// is the build's receipts and state roots, as imp_b_root_us, so the builder
// can count execution alone (tests/node/ft_budget).
var imp_ins_fd: u64;
var imp_ins_v: [u8; 8];
var imp_b_root_ins: u64;
unitless imp_b_root_ins "a count of CPU instructions (a perf counter) the build's root computation took, not a root";
var imp_ins_r0: u64;

@total fn imp_ins_now() -> u64 {
    let f = imp_ins_fd;
    if f == 0 || syscall6(0, f - 1, bufaddr(imp_ins_v), 8, 0, 0, 0) != 8 {
        return 0;
    }
    let v = 0;
    let i = 8;
    while i > 0 fuel 8 { i = i - 1; v = (v << 8) | imp_ins_v[i]; }   // little-endian
    return v;
}

// The build's roots (imp_px_exec): their start's clock (us), and their time
// (us) with imp_b_root_ins their instructions.
@total fn imp_root_t0() -> u64 {
    imp_ins_r0 = imp_ins_now();
    return imp_now_us();
}

@total fn imp_root_took(ru: u64) -> u64 {
    imp_b_root_ins = wsub(imp_ins_now(), imp_ins_r0);
    return wsub(imp_now_us(), ru);
}

// Build mode with skipping: leaves out tx k.
@insns(40) @total @pre(k < IMP_MAX_TX) @bound(IMP_STEP_COST) fn imp_skip_tx(k: u64) -> u64 {
    if imp_bad_tx == 18446744073709551615 {
        imp_bad_tx = k;
    }
    store8(imp_skip_m() + k, 1);
    imp_n_skip = wadd(imp_n_skip, 1);
    return 0;
}

fn imp_execute(blk: u64) -> u64 {
    imp_bad_tx = 18446744073709551615;
    imp_n_skip = 0;
    imp_px_on = 0;
    let e = imp_execute1(blk);
    hd_hx_n = 0;
    tp_bat_begin(0);         // off; a failed block's pending writes go
    if imp_px_on != 0 {
        if imp_px_on == 1 {
            imp_px_stop();
        }
        imp_px_on = 0;
        if e != 0 {
            // a sender the workers had not recovered yet was due before
            // anything that failed after the sender loop
            let se = imp_px_senders(blk);
            if se != 0 {
                imp_exec_reached = 0;
                e = se;
            }
        }
    }
    if cap_full != 0 {
        return ImpErr.UnavCap;
    }
    return e;
}

// ---- in-block parallel execution --------------------------------------------
// With TL_PAR=<n> in the environment (1 to 16, read at imp_init; without it
// imp_px_dflt, which only the validator sets, a quarter of its CPUs; TL_PAR_MIN
// the smallest block, default 128 txs), a verified block of that many txs
// runs them speculatively in n worker processes forked after the block's
// pre-execution, which see its state before its first tx: worker w takes
// txs w, w + n, ..., recovers each one's sender (unless hinted) and runs it
// recording its node reads and writes (node/iface.tl exec_par_run) into its
// region of a shared mapping, then marks the tx's header. The committer (this
// process) takes the txs in order: a record whose reads still match its node
// state is replayed (exec_par_commit), anything else runs here as before
// (exec_par_sync, exec_tx), so the node state, receipts and roots are the
// sequential ones and the node's writes stream in tx order. A sender error
// keeps its precedence: when the block fails, imp_execute recovers the
// senders the workers had not, in order, before giving the failure.
// Per tx header (PX_HDR bytes): state (0 pending, 1 record, 2 run here,
// 3 sender failed), record offset, record length, sender recovered, sender.
const PX_HDR = 72;
const PX_WREG = 268435456;
const PX_MAXW = 16;
// Workers imp_px_nk may count: TL_PARX's (exec/par_ahead.tl PAX_MAXW) as
// well as TL_PAR's PX_MAXW, the length of imp_px_pid and imp_px_unk. A loop
// over imp_px_nk takes this much fuel: with PX_MAXW, a TL_PARX committer
// waiting for 17 or more workers (TL_PARX_WAIT=1, the default once
// pax_place gives each a core) ran its dead-worker check out of fuel and
// trapped.
const PX_MAXK = 64;
const PX_BAR_SPIN = 8;            // sched_yield looks before imp_px_bar sleeps on a futex
const PX_QSTEP = 16;              // slot entries moved per look while the committer waits (st_q_step)
const PX_NAP_SPIN = 8;            // sched_yield looks before the committer sleeps on a record (imp_px_nap)
const PX_NAP_NS = 500000;         // the longest such sleep (a missed wake)
const PX_LATE_NAPS = 64;          // persistent workers: naps on one record with no worker's beat moving (~32 ms) before the committer runs its tx itself
const PX_LATE_CAP = 2048;         // ... or that many naps on it whatever the beats (~1 s)
const PX_BEAT_OFF = 1024;         // worker w's progress count at imp_px_slots() + PX_BEAT_OFF + 8 w (imp_px_beat)
const PX_DONE_OFF = 512;          // node/vpx.tl done words at imp_px_slots() + PX_DONE_OFF + 8 w (past imp_px_nap's wake word at 16 * PX_MAXW)
const PX_HTN = 131072;      // sender table slots (twice IMP_MAX_TX)
var imp_px_w: u64;          // workers (0: off)
var imp_px_min: u64;
var imp_px_mem: u64;        // shared mapping: headers, then a region per worker
var imp_px_pid: [u64; PX_MAXK];  // live workers (0: reaped; exec/par_ahead.tl's too)
// A worker's pid waits in imp_px_pid from its fork (or its tree forker's
// report) until it is taken out by px_unpark, whose token must then end:
// reaped (wait4 gave it, or its group was reaped, px_reaped) or, in a
// forked child's copy of the table, not this process's (px_not_ours).
// Only px_park and px_unpark store into the table (122); a slot cleared
// without ending its worker is a dropped token (124). TL_PAR's workers
// (here), TL_PARX's (exec/par_ahead.tl), the verifier's (node/vpx.tl) and
// the follower's (node/fpx.tl) all go through px_set, px_gone and
// px_forget (docs/TYPESTATE.md, PxWorker).
session PxWorker {
    -> PxLive by px_pid;
    PxLive -> by px_park;
    -> PxLive by px_unpark;
    PxLive -> by px_reaped;
    PxLive -> by px_not_ours;
    PxLive -> by px_kill;
    parks imp_px_pid;
    drain px_exit;
    callers;
    outlives;
}
var imp_px_opid: u64;       // the process whose workers imp_px_pid names (px_park's)
@total fn px_pid(p: u64) -> PxLive { return p; }
@total fn px_park(w: u64, c: PxLive) -> u64 { imp_px_pid[w % PX_MAXK] = c; imp_px_opid = nd_getpid(); return 0; }
// Worker c killed and reaped (wait4 gives ECHILD at once for one forked
// by a tree's forker rather than this process).
@total fn px_kill(c: PxLive) -> u64 { syscall6(62, c, 9, 0, 0, 0, 0); syscall6(61, c, bufaddr(imp_px_st), 0, 0, 0, 0); return 0; }
// The drain: an exit of code that reaches the table (its callers) kills
// and reaps every worker first, so none outlives the process even without
// its death signal; a forked process's copy (not imp_px_opid's) names its
// parent's workers and is only forgotten.
@halts("halt primitive: stops the process") fn px_exit(code: u64) -> ! {
    let own = imp_px_opid == nd_getpid();
    let w = 0;
    while w < PX_MAXK fuel PX_MAXK {
        let c = px_unpark(w);
        if c != 0 {
            if own {
                px_kill(c);
            } else {
                px_not_ours(c);
            }
        }
        w = w + 1;
    }
    return fx_exit(code);
}
// The speculative build child's slot (node/propose.tl pr_fork parks it,
// session FxChild there): declared here, with its unpark, its end and its
// drain fx_exit, so px_exit, which every build that forks a child has,
// ends in that drain and drains this slot too (a drain ending in another
// table's drain counts as both). A forked process's copy (not
// pr_fx_opid's: a worker forked while the child builds) names its
// parent's child and only forgets it.
const PR_FX_Z = 4;                 // pr_fx_pid's slots: the child, then finished ones not reaped yet (propose.tl pr_fx_zpark)
var pr_fx_pid: [u64; PR_FX_Z];     // 0: the building (or exited) child, 0 none; 1..: finished children to reap
var pr_fx_opid: u64;               // the process that parked it (pr_fx_park)
var pr_fx_wst: [u8; 16];           // its wait4 status
session FxChild {
    -> FxLive by pr_fx_unpark;
    FxLive -> by pr_fx_end;
    FxLive -> by pr_fx_not_ours;
    parks pr_fx_pid;
    drain fx_exit;
    callers;
    outlives;
}
@halts("unreviewed") fn pr_fx_unpark(i: u64) -> FxLive { let c = pr_fx_pid[i % PR_FX_Z]; pr_fx_pid[i % PR_FX_Z] = 0; return c; }
// The child c killed and reaped.
@total fn pr_fx_end(c: FxLive) -> u64 { syscall6(62, c, 9, 0, 0, 0, 0); syscall6(61, c, bufaddr(pr_fx_wst), 0, 0, 0, 0); return 0; }   // SIGKILL, wait4
@total fn pr_fx_not_ours(c: FxLive) -> u64 { return 0; }
// The drain: an exit of code that reaches the slot kills and reaps the
// child first, so it does not outlive the validator even without its
// death signal.
@halts("halt primitive: stops the process") fn fx_exit(code: u64) -> ! {
    let own = pr_fx_opid == nd_getpid();
    let i = 0;
    while i < PR_FX_Z fuel PR_FX_Z {
        let c = pr_fx_unpark(i);
        if c != 0 {
            if own {
                pr_fx_end(c);
            } else {
                pr_fx_not_ours(c);
            }
        }
        i = i + 1;
    }
    return rt_fatal(code);
}
@total fn px_unpark(w: u64) -> PxLive { let c = imp_px_pid[w % PX_MAXK]; imp_px_pid[w % PX_MAXK] = 0; return c; }
@total fn px_reaped(c: PxLive) -> u64 { return 0; }
@total fn px_not_ours(c: PxLive) -> u64 { return 0; }
// Worker w's pid p into its slot (nothing for 0: a fork or report that
// failed leaves the slot empty).
@total fn px_set(w: u64, p: u64) -> u64 {
    let c = px_pid(p);
    if c != 0 {
        px_park(w, c);
    }
    return 0;
}
// Worker w was reaped (or never ran): its slot empties.
@total fn px_gone(w: u64) -> u64 {
    let c = px_unpark(w);
    if c != 0 {
        px_reaped(c);
    }
    return 0;
}
// A forked child's copy of slot w names its parent's worker: dropped.
@total fn px_forget(w: u64) -> u64 {
    let c = px_unpark(w);
    if c != 0 {
        px_not_ours(c);
    }
    return 0;
}
// The shared mapping imp_px_mem (imp_px_init, imp_px_own): the tx headers
// (PX_HREG bytes), a PX_WREG-byte record region per worker (PX_MAXW of
// them; MAP_NORESERVE, so only the pages used cost anything), then the pid
// slots and done words (imp_px_slots, 4096 bytes). Mapped at its largest
// whatever TL_PAR's count, so its size is a constant (a span global) and
// the getters below prove every access.
const PX_HREG = 4718592;          // PX_HDR * IMP_MAX_TX
const PX_SLOT0 = 4299685888;      // PX_HREG + PX_MAXW * PX_WREG
const PX_MEMSZ = 4299689984;      // PX_SLOT0 + 4096
@halts("unreviewed") @span(return, PX_MEMSZ) fn ipx_mem() -> u64 {
    if imp_px_mem == 0 { exit(95); }
    return imp_px_mem;
}
// Tx k's header.
@halts("unreviewed") @span(return, PX_HDR) fn ipx_h(k: u64) -> u64 {
    let m = ipx_mem();
    if k >= IMP_MAX_TX { exit(95); }
    return m + PX_HDR * k;
}
// Worker w's record region.
@halts("unreviewed") @span(return, PX_WREG) fn ipx_reg(w: u64) -> u64 {
    let m = ipx_mem();
    if w >= PX_MAXW { exit(95); }
    return m + PX_HREG + PX_WREG * w;
}
// The n bytes at offset off of the mapping (a record its header names).
@total @span(return, n) fn ipx_rec(off: Off, n: u64) -> u64 {
    return mem_sl(ipx_mem(), PX_MEMSZ, off, n);
}
// Tx k's header cleared for a block.
@total fn ipx_hclear(k: u64) -> u64 {
    let h = ipx_h(k);
    store64(h, 0);
    store64(h + 24, 0);
    store64(h + 48, 0);
    store64(h + 56, 0);
    store64(h + 64, 0);
    return 0;
}
// The lane tables (imp_px_init, private, so each worker forks a clear
// copy): imp_px_ht PX_HTN words; imp_px_hc PX_HTN words of lane counts,
// then per tx its lane tag (a word), the lane slots used (a word each)
// and its committer mark (a byte).
const PX_HTSZ = 1048576;          // 8 * PX_HTN
const PX_HCSZ = 2162688;          // 8 * PX_HTN + 17 * IMP_MAX_TX
const PX_TG0 = 1048576;           // 8 * PX_HTN
const PX_HU0 = 1572864;           // PX_TG0 + 8 * IMP_MAX_TX
const PX_HK0 = 2097152;           // PX_HU0 + 8 * IMP_MAX_TX
@halts("unreviewed") @span(return, PX_HTSZ) fn ipx_htm() -> u64 {
    if imp_px_ht == 0 { exit(95); }
    return imp_px_ht;
}
@halts("unreviewed") @span(return, PX_HCSZ) fn ipx_hcm() -> u64 {
    if imp_px_hc == 0 { exit(95); }
    return imp_px_hc;
}
@halts("unreviewed") fn ipx_ht_ld(i: u64) -> u64 {
    let m = ipx_htm();
    if i >= PX_HTN { exit(95); }
    return load64(m + 8 * i);
}
@halts("unreviewed") fn ipx_ht_st(i: u64, v: u64) -> u64 {
    let m = ipx_htm();
    if i >= PX_HTN { exit(95); }
    store64(m + 8 * i, v);
    return 0;
}
@halts("unreviewed") fn ipx_hc_ld(i: u64) -> u64 {
    let m = ipx_hcm();
    if i >= PX_HTN { exit(95); }
    return load64(m + 8 * i);
}
@halts("unreviewed") fn ipx_hc_st(i: u64, v: u64) -> u64 {
    let m = ipx_hcm();
    if i >= PX_HTN { exit(95); }
    store64(m + 8 * i, v);
    return 0;
}
@halts("unreviewed") fn ipx_tg_ld(k: u64) -> u64 {
    let m = ipx_hcm();
    if k >= IMP_MAX_TX { exit(95); }
    return load64(m + PX_TG0 + 8 * k);
}
@halts("unreviewed") fn ipx_tg_st(k: u64, v: u64) -> u64 {
    let m = ipx_hcm();
    if k >= IMP_MAX_TX { exit(95); }
    store64(m + PX_TG0 + 8 * k, v);
    return 0;
}
@halts("unreviewed") fn ipx_hu_ld(j: u64) -> u64 {
    let m = ipx_hcm();
    if j >= IMP_MAX_TX { exit(95); }
    return load64(m + PX_HU0 + 8 * j);
}
@halts("unreviewed") fn ipx_hu_st(j: u64, v: u64) -> u64 {
    let m = ipx_hcm();
    if j >= IMP_MAX_TX { exit(95); }
    store64(m + PX_HU0 + 8 * j, v);
    return 0;
}
@halts("unreviewed") fn ipx_hk_ld(k: u64) -> u64 {
    let m = ipx_hcm();
    if k >= IMP_MAX_TX { exit(95); }
    return load8(m + PX_HK0 + k);
}
@halts("unreviewed") fn ipx_hk_st(k: u64, v: u64) -> u64 {
    let m = ipx_hcm();
    if k >= IMP_MAX_TX { exit(95); }
    store8(m + PX_HK0 + k, v & 255);
    return 0;
}
// imp_init's per-tx arena blocks: tx k's sender (32 bytes), its system,
// skip and still-due bytes, its group and worker words.
@halts("unreviewed") @span(return, 32) fn ipx_snd(k: u64) -> u64 {
    let m = imp_senders_m();
    if k >= IMP_MAX_TX { exit(95); }
    return m + 32 * k;
}
@halts("unreviewed") fn ipx_sys(k: u64) -> u64 {
    let m = imp_sys_m();
    if k >= IMP_MAX_TX { exit(95); }
    return load8(m + k);
}
@halts("unreviewed") fn ipx_skip(k: u64) -> u64 {
    let m = imp_skip_m();
    if k >= IMP_MAX_TX { exit(95); }
    return load8(m + k);
}
@halts("unreviewed") fn ipx_need(k: u64) -> u64 {
    let m = imp_px_need_m();
    if k >= IMP_MAX_TX { exit(95); }
    return load8(m + k);
}
@halts("unreviewed") fn ipx_need_set(k: u64, v: u64) -> u64 {
    let m = imp_px_need_m();
    if k >= IMP_MAX_TX { exit(95); }
    store8(m + k, v & 255);
    return 0;
}
const PX_W8SZ = 524288;           // 8 * IMP_MAX_TX
@halts("unreviewed") @span(return, PX_W8SZ) fn ipx_gidm() -> u64 {
    if imp_px_gid == 0 { exit(95); }
    return imp_px_gid;
}
@halts("unreviewed") fn ipx_gid_ld(k: u64) -> u64 {
    let m = ipx_gidm();
    if k >= IMP_MAX_TX { exit(95); }
    return load64(m + 8 * k);
}
@halts("unreviewed") @span(return, PX_W8SZ) fn ipx_wkm() -> u64 {
    if imp_px_wk == 0 { exit(95); }
    return imp_px_wk;
}
@halts("unreviewed") fn ipx_wk_ld(k: u64) -> u64 {
    let m = ipx_wkm();
    if k >= IMP_MAX_TX { exit(95); }
    return load64(m + 8 * k);
}
@halts("unreviewed") fn ipx_wk_st(k: u64, v: u64) -> u64 {
    let m = ipx_wkm();
    if k >= IMP_MAX_TX { exit(95); }
    store64(m + 8 * k, v);
    return 0;
}
// futex(2) on the shared word at a: FUTEX_WAKE (op 1) of up to v waiters,
// else FUTEX_WAIT while the word's low 32 bits are still v's, at most ns
// nanoseconds (0: no timeout).
var imp_px_fts: [u8; 16];
@trusted("futex(2) FUTEX_WAIT or FUTEX_WAKE (shared) on the 8-byte word a spans, its timeout the 16-byte imp_px_fts or none: the kernel reads nothing else") @span(a, 8) fn imp_px_futex(a: u64, op: u64, v: u64, ns: u64) -> u64 {
    if op == 1 { return syscall6(202, a, 1, v, 0, 0, 0); }
    if ns == 0 { return syscall6(202, a, 0, v & 4294967295, 0, 0, 0); }
    let ts = bufaddr(imp_px_fts);
    store64(ts, ns / 1000000000);
    store64(ts + 8, ns % 1000000000);
    return syscall6(202, a, 0, v & 4294967295, ts, 0, 0);
}
// setpgid(2) (nr 109) or clone(2) (nr 56) as fork(2) with CLONE_PARENT:
// process control with no memory argument.
@trusted("setpgid(2) (nr 109) or clone(2) (nr 56) with flags CLONE_PARENT and SIGCHLD (32785) and no stack: no memory arguments; halts on any other call") fn imp_px_proc(nr: u64, a: u64, b: u64) -> u64 {
    if nr == 109 { return syscall6(109, a, b, 0, 0, 0, 0); }
    if nr == 56 && a == 32785 && b == 0 { return syscall6(56, 32785, 0, 0, 0, 0, 0); }
    exit(95);
    return 0;
}
// TL_PARX's table (exec/par_ahead.tl sets imp_pa_tab to its pax_tab with
// imp_pa_on): n bytes at offset off, a header (IMP_PA_HDR0 + PX_HDR g),
// the transactions-root words or a record a header names.
const IMP_PA_HDR0 = 20480;        // par_ahead.tl PAX_HDR0
@trusted("imp_pa_tab is 0 or exec/par_ahead.tl's pax_tab, the nd_shm map of PAX_REG0 + pax_w * PAX_WREG bytes pax_init makes (never unmapped): its control page, headers and the record regions whose offsets and lengths the headers hold; halts on 0 and on an offset or length past 2^40") @span(return, n) fn imp_pa_at(off: u64, n: u64) -> u64 {
    if imp_pa_tab == 0 || off >= 1099511627776 || n >= 1099511627776 { exit(95); }
    return imp_pa_tab + off;
}
@range(PX_MAXK) var imp_px_nk: u64;         // workers forked for this block (TL_PAR's or TL_PARX's): a loop over it takes PX_MAXK fuel (119)
var imp_px_unk: [u64; PX_MAXK];  // 1: worker w is still being forked (imp_px_spawn), its pid not read yet
var imp_px_pg: u64;         // the workers' process group (worker 0's pid; 0: none)
var imp_px_ppid: u64;       // the committer's pid: the block's workers die with it (imp_pdeath)
var imp_px_ch: [u64; 8];    // imp_px_dead's chain of forkers
var imp_px_on: u64;         // this block runs with workers
var imp_px_need: u64;       // per tx: 1 while its sender is not recovered
var imp_px_st: [u8; 16];    // wait4 status word
var imp_px_rep: u64;        // records replayed
var imp_px_run: u64;        // txs run on the committer in a parallel block
var imp_px_blocks: u64;
var imp_px_lbl: [u8; 128] = " par_blocks= par_rep= par_run= par_wait_us= par_commit_us= par_local_us= par_wr= par_wx= par_cr= par_cw= par_skip= par_chk=";
var imp_px_tw: u64;         // committer time waiting for records (us)
var imp_px_ww: u64;         // the same on the monotonic clock whatever TL_PAR_TIME says (us): only records not in at the first look
var imp_px_wn: u64;         // records the committer waited for (TL_PARX_WAIT)
var imp_px_tc: u64;         // checking and replaying records
var imp_px_tl: u64;         // running txs itself
var imp_px_wr: u64;         // workers' sender recovery (us, summed over txs)
var imp_px_wx: u64;         // workers' recorded execution (us, summed over txs)
// exec/par_ahead.tl (TL_PARX): this block's txs have headers ahead
// (imp_px_on 2), from header imp_pa_g of the table at imp_pa_hdr, records
// in imp_pa_tab, of generation imp_pa_gen; imp_pa_n gets the block's txs.
var imp_pa_on: u64;
var imp_pa_tab: u64;
var imp_pa_hdr: u64;
var imp_pa_g: u64;
var imp_pa_cap: u64;
var imp_pa_gen: u64;
var imp_pa_bi: u64;          // the block's place in its window
var imp_pa_n: u64;
var imp_pa_wait: u64;        // 1: wait for each record (TL_PARX_WAIT), else run a tx whose record is not in (recovering its sender when that is not in either)
// Window owners (TL_PARX_OWN; node/handler.tl exec_par_own): window
// transactions the committer ran itself before their worker did (late or
// self), which that worker may still run with its writes kept in its state;
// resolved at the worker's next record: a record found has its writes noted
// as the committer's, one run without a record taints the worker (every
// read checked until the window ends), one skipped needs nothing.
const IMP_PO_MAX = 8192;
var imp_po: [u64; 8192];
@capacity(8192, drop) var imp_pon: u64;
var imp_po_tn: [u64; 64];   // 1: worker w checks every read this window
var imp_po_nt: u64;         // taints (summary parx_otaint)

@total fn imp_po_clear() -> u64 {
    imp_pon = 0;
    let w = 0;
    while w < 64 fuel 64 {
        imp_po_tn[w] = 0;
        w = w + 1;
    }
    return 0;
}

@total fn imp_po_taint(w: u64) -> u64 {
    if w < 64 && imp_po_tn[w] == 0 {
        imp_po_tn[w] = 1;
        imp_po_nt = wadd(imp_po_nt, 1);
    }
    return 0;
}

// Only after the committer's wait for the record ended (cr_resume, the
// critical-path tracer's resume, runs on every exit of imp_px_exec's wait
// loop): registered inside the loop, a fallback raced a live owner still
// waiting at the phase-1 barrier for a dead sibling (#654; 132).
@after(cr_resume) @total fn imp_po_push(gk: u64) -> u64 {
    if imp_pon >= IMP_PO_MAX {
        return exec_par_ooff();
    }
    imp_po[imp_pon] = gk;
    imp_pon = imp_pon + 1;
    return 0;
}

// Before a record of worker w: the pending transactions w is past now (it
// publishes its records in order) or that have their outcome.
@total fn imp_po_resolve(w: u64) -> u64 {
    let i = 0;
    let m = 0;
    while i < imp_pon && i < IMP_PO_MAX fuel 8192 {
        let gk = imp_po[i];
        let keep = 0;
        if gk < 1048576 {           // par_ahead.tl PAX_CAP
            let hh = imp_pa_at(IMP_PA_HDR0 + PX_HDR * gk, PX_HDR);
            let s = imp_px_state(hh);
            let o = load64(hh + 24);
            if s == 1 {
                let rl = load64(hh + 16);
                exec_par_ofore(imp_pa_at(load64(hh + 8), rl), rl);
            } else if s == 2 {
                if o != 0 && o <= imp_px_nk && load64(hh + 16) == 1 {
                    imp_po_taint(o - 1);
                }
            } else if s == 0 && o != 0 && o <= imp_px_nk && o != wadd(w, 1) {
                keep = 1;            // another worker's, not reached yet
            }
        }
        if keep == 1 && m < IMP_PO_MAX {
            imp_po[m] = gk;
            m = m + 1;
        }
        i = i + 1;
    }
    imp_pon = m;
    return 0;
}

var imp_px_n1nap: u64;       // TL_PAR (imp_px_on 1): the committer's naps on a pending record (imp_px_nap)
var imp_px_n1late: u64;      // TL_PAR: records given up after PX_LATE_NAPS naps (the tx run here)
var imp_px_n1self: u64;      // TL_PAR: txs run here without waiting, the block's workers given up (imp_px_dall)
var imp_px_lbl8: [u8; 32] = " par_naps= par_late= par_self=";
var imp_px_late: u64;        // TL_PARX: txs run here with their sender in but no record yet
var imp_px_self: u64;        // TL_PARX: txs whose sender the committer recovered (no worker had yet)
var imp_px_inv: u64;         // TL_PARX: records whose reads no longer matched

// The state of tx header h (0 pending).
@total @span(h, 8) fn imp_px_state(h: u64) -> u64 {
    let s = load64(h);
    if imp_px_on == 2 {
        if (s >> 8) != imp_pa_gen {
            return 0;
        }
        return s & 255;
    }
    return s;
}

// Sender affinity (TL_PAR_AFF, default 1): the workers first recover the
// senders still due (worker w: txs w, w + n, ...), wait for all of them,
// then each computes the same assignment (a sender's txs go to the worker
// its first tx went to; a new sender to the worker with the fewest txs so
// far) and runs its txs in order keeping its own writes (exec_par_keep),
// so a sender's nonce chain replays from one worker. A worker whose write
// the committer did not take as recorded (a rerun, a skipped tx) has left
// the committer's state: its later records get every read checked
// (exec_par_full). TL_PAR_BUILD (default 1 with TL_PAR= in the
// environment, 0 under the validator's default): built blocks run in
// parallel too, the committer skipping what sequential building skips.
var imp_px_aff: u64;
var imp_px_dflt: u64;       // TL_PAR's workers when the environment has no TL_PAR= (the validator sets it: val_glue vg_par_default)
var imp_px_bld: u64;
var imp_px_div: [u64; 16];  // committer: worker w left the committer's state
var imp_px_dall: u64;       // committer: every worker did (a dead worker)
var imp_px_bad: u64;        // committer: a worker of this block stopped short
var imp_px_ndiv: u64;       // workers that left (summed over blocks)
var imp_px_ht: u64;         // worker: sender table of the assignment
var imp_px_cnt: [u64; 16];  // worker: txs assigned per worker
// Nonce lanes (worker, with the assignment): a tx's lane is its sender
// and nonce key. A 2D nonce key (nonzero, not all ones) has its own nonce
// slot, so each (sender, key) is a lane of its own; every expiring nonce
// tx (key all ones) shares the Nonce precompile's ring pointer, whatever
// its sender, so they are all one lane. A lane holding more than
// TL_PAR_HOT percent of the block's txs (default 50, 0: off) is one
// chain no worker can split: the block runs on the committer (state 2),
// not on one worker the committer then waits on.
const PX_TEXP = 1;          // the expiring lane's tag
var imp_px_hc: u64;         // worker: lane counts (PX_HTN slots: first tx + 1 | count << 32)
var imp_px_hotp: u64;
var imp_px_kh: [u8; 16] = "TL_PAR_HOT=";
// TL_PAR_XPTR (default 1): each worker predicts the Nonce precompile's
// expiring ring pointer (slot 3) for its expiring-nonce txs, so they run
// in parallel keyed by sender; 0 keeps them one serial lane (hot blocks).
var imp_px_xptr: u64;
var imp_px_kx: [u8; 16] = "TL_PAR_XPTR=";
var imp_px_xone: u64;        // 1: the last expiring-hot block's expiring txs were mostly one sender's (imp_px_xnote)
var imp_px_xa: [u8; 32];     // the Nonce precompile's address
var imp_px_xk: [u8; 32];     // slot 3
var imp_px_xv: [u8; 32];
// Load balance (committer, summed over blocks): per block, the busiest
// and the least busy worker's recorded execution (us) and txs.
var imp_px_bwt: [u64; 16];  // this block's execution per worker (us)
var imp_px_bwn: [u64; 16];  // this block's txs per worker
var imp_px_wmax: u64;
var imp_px_wmin: u64;
var imp_px_nmax: u64;
var imp_px_nmin: u64;
var imp_px_lbl7: [u8; 64] = " par_wmax_us= par_wmin_us= par_wmax_n= par_wmin_n= par_hot=";
var imp_px_nhot: u64;        // blocks run serially: their expiring lane was hot

// Adds the last block's busiest and least busy worker to the sums and
// clears the block's counts.
@total fn imp_px_wfold() -> u64 {
    let hi = 0;
    let lo = 18446744073709551615;
    let nh = 0;
    let nl = 18446744073709551615;
    let w = 0;
    while w < imp_px_w && w < 16 fuel 16 {
        if imp_px_bwt[w] > hi {
            hi = imp_px_bwt[w];
        }
        if imp_px_bwt[w] < lo {
            lo = imp_px_bwt[w];
        }
        if imp_px_bwn[w] > nh {
            nh = imp_px_bwn[w];
        }
        if imp_px_bwn[w] < nl {
            nl = imp_px_bwn[w];
        }
        imp_px_bwt[w] = 0;
        imp_px_bwn[w] = 0;
        w = w + 1;
    }
    if nh != 0 {
        imp_px_wmax = wadd(imp_px_wmax, hi);
        imp_px_wmin = wadd(imp_px_wmin, lo);
        imp_px_nmax = wadd(imp_px_nmax, nh);
        imp_px_nmin = wadd(imp_px_nmin, nl);
    }
    return 0;
}
// Conflict groups a pipelined selector chose (drivers/node_build.tl): the
// caller sets imp_px_gid (per tx of the next block, the index of its
// group's first tx) and imp_px_gn to the block's length; imp_execute1
// takes them for that block only (imp_px_gok), and the workers' assignment
// then sends each group whole to one worker instead of each sender.
var imp_px_gid: u64;        // IMP_MAX_TX x 8
var imp_px_gn: u64;
var imp_px_gok: u64;
var imp_px_wk: u64;         // worker: each tx's worker (IMP_MAX_TX x 8)
var imp_px_lbl2: [u8; 16] = " par_div=";
var imp_px_lbl3: [u8; 16] = " par_fast=";
// Sharded commit (imp_px_shard): once every worker ran its txs, each lists
// its records' written keys in its part of imp_px_kmem, builds its part of
// the owner table from every list, and marks each record of its own (header
// byte 53: 1 when no other worker wrote a key it reads, 2 when one did).
// The committer replays a record marked 1 checking only its delta-window
// slots (exec_par_fast) while it has taken every earlier record of the
// block as recorded: no tx run here, no worker left (imp_px_run0,
// imp_px_ndiv0, imp_px_dall). imp_px_kmem: per worker its list's length
// (word w), barrier words at 256 and 512, then the lists (PX_KLN words
// each), then the table parts (PX_KTB bytes each).
const PX_KLN = 1048576;
const PX_KTB = 33558528;     // 64 + 16 * 2^21, page-rounded
var imp_px_kmem: u64;
var imp_px_ep: u64;          // the barrier's epoch when not 0 (node/fpx.tl's workers, which count no blocks)
var imp_px_run0: u64;
var imp_px_ndiv0: u64;
var imp_px_nfast: u64;      // records replayed by the sharded commit
var imp_px_shd: u64;        // TL_PAR_SHARD: 0 off, 1 (default) on, 2 the committer waits for each mark (tests), 3 for every record and mark of the block before it starts (the serial floor, par_ser_us)
var imp_px_k6: [u8; 16] = "TL_PAR_SHARD=";
var imp_px_k7: [u8; 16] = "TL_PAR_TIME=";
var imp_px_k8: [u8; 16] = "TL_PAR_NOFORK=";
var imp_px_k9: [u8; 16] = "TL_PAR_TRUST=";
var imp_px_trust: u64;      // TL_PAR_TRUST (default 1): the trusted commit (handler.tl exec_par_trust), and with TL_PAR_SHARD=1 no sharded-commit marks
var imp_px_lbl6: [u8; 16] = " par_trust=";
var imp_px_nofk: u64;       // TL_PAR_NOFORK=w (tests): worker w's fork fails, and with it its subtree
var imp_px_k10: [u8; 16] = "TL_PAR_NOWAKE=";
var imp_px_nowk: u64;       // TL_PAR_NOWAKE=1 (tests): imp_px_pub wakes nobody, so every nap ends by its timeout
var imp_px_tim: u64;        // TL_PAR_TIME=1: the per-tx timers (a clock call each, so off by default); 2: on thread CPU time
var imp_px_troot: ImpUs;      // parallel blocks: receipts and state roots (us)
var imp_px_lbl4: [u8; 16] = " par_root_us=";
var imp_px_tm: u64;         // TL_PAR_TIME: committer waiting for sharded-commit marks (us)
var imp_px_ts: ImpUs;         // TL_PAR_TIME: the committer's serial tx loop less its waits (us)
var imp_px_lbl5: [u8; 64] = " par_mark_us= par_ser_us= par_rcpt_us= par_fork_us=";
var imp_px_tfk: u64;        // TL_PAR_TIME: the parent forking its workers (us)
var imp_px_trc: u64;        // TL_PAR_TIME: the committer's receipts (us)
var imp_px_rt: u64;         // and its RLP after the cumulative gas (0: encode it)
var imp_px_rb: u64;         // the committer's next receipt: its bloom from the worker (0: compute it)
// Persistent workers (node/vpx.tl: the validator's, forked once and kept on
// the verifier's state): imp_px_pool 1 while they live, and the committer
// hands them a block (imp_px_pub, its digest imp_px_pdig, generation
// imp_px_pgen) instead of forking; a worker runs imp_execute1 with
// imp_px_role = its index + 1 up to the forks, does its part and returns.
// Its done word (imp_px_slots() + PX_DONE_OFF + 8 w) holds 2 * the generation it
// finished + 1 when it stopped short.
var imp_px_pool: u64;
var imp_px_pub: u64;
var imp_px_pdig: [u8; 32];
var imp_px_pgen: u64;
var imp_px_role: u64;
var imp_px_vpx: u64;         // TL_VPX (default 1): the validator's verification takes persistent workers
var imp_px_k12: [u8; 8] = "TL_VPX=";
var imp_px_k14: [u8; 16] = "TL_PX_HINT=";  // TL_PX_HINT (default 1): record hints (handler.tl px_hints)

// Warm build (TL_WARM_BUILD=1, with TL_PAR=): a build's transactions run on
// the persistent workers (node/vpx.tl) rather than on workers forked for
// the block. The builder (propose.tl pr_build: the validator's forked
// speculative child, or drivers/node_build.tl) posts the block it is about
// to execute to a mailbox the workers forked with, never to the mirror ring
// (only the verifier writes that): imp_wm_box words 0 the last generation
// handed to the workers by anyone (vpx_hand's too), 8 the last build
// generation posted, 16 a build generation abandoned (the committer
// stopped: its workers leave the rest). The payload at imp_wm_pay: 0 the
// generation, 8 the block's length, 16 its hints, 24 imp_b_defer, 32 1 when
// imp_b_preal is given, 40 the parent's digest (the overlay or head the
// workers open), 72 imp_b_preal, then from WM_RAW the block, then its
// hints. The workers' records go to the verifier's mapping (imp_px_mem),
// which the builder keeps (no imp_px_own), and the verifier hands no block
// while a warm build runs.
//
// One build holds the workers and their headers at a time: words 32 (the
// pid of the process that posted last) and 40 (its generation while its
// build runs, 0 once it is done). A builder posts only while no other live
// process holds them, and a builder leaves (word 16) only its own
// generation. The validator's speculative build child and the validator's
// own build both post: when the child, still building for a view that was
// not taken, ended its build after the validator posted the proposal's,
// imp_wm_done wrote the latest generation (the validator's) to word 16, the
// workers left the proposal's build, and its committer waited out every
// transaction's record (imp_px_exec's naps, ~4 ms a tx: blocks of tens of
// transactions at the build deadline); posting over a live build also
// cleared the headers the other committer was reading.
var imp_wm: u64;
var imp_wm_dflt: u64;       // TL_WARM_BUILD's default (the validator sets 1: val_glue vg_par_default)
var imp_wm_k: [u8; 16] = "TL_WARM_BUILD=";
var imp_wm_box: u64;        // shared, 4096 (vpx_init), 0 off
var imp_wm_pay: u64;        // shared, WM_PAY
var imp_wm_pend: u64;       // builder: this build was posted
var imp_wm_cur: u64;        // worker: the build generation it runs (0 none)
var imp_wm_hands: u64;
var imp_wm_miss: u64;       // builds not posted (the workers busy or off)
var imp_wm_held: u64;       // of those, another live builder held the workers
var imp_wm_g: u64;          // builder: the generation it posted
var imp_wm_lbl: [u8; 64] = " wm_hands= wm_miss= wm_lat_us= wm_dec_us= wm_run_us=";
const WM_PAY = 16777216;
const WM_RAW = 128;
const WM_IDLE_MS = 50;

// 1 when every persistent worker finished generation g (or died), waiting
// at most ms.
@nondeterministic("waits for the warm-build workers to go idle: polls their done slots with sched_yield and gives up after a monotonic-clock timeout, and the build then runs without them") @total fn imp_wm_idle(g: u64, ms: u64) -> u64 {
    imp_px_pgen = g;
    let t0 = imp_now_ms();
    let w = 0;
    let i = 0;
    while w < imp_px_w fuel 18446744073709551615 {
        imp_px_bad = 0;
        if imp_px_pdone(w) == 1 {
            w = w + 1;
        } else {
            i = wadd(i, 1);
            if (i & 63) == 0 && wsub(imp_now_ms(), t0) > ms {
                return 0;
            }
            syscall6(24, 0, 0, 0, 0, 0, 0);
        }
    }
    imp_px_bad = 0;
    return 1;
}
// The warm builds' mailbox and payload, mapped once (node/vpx.tl vpx_init).
@total fn imp_wm_map() -> u64 {
    imp_wm_box = nd_mmap_shared(4096);
    imp_wm_pay = nd_mmap_shared(WM_PAY);
    return 0;
}
@halts("unreviewed") @span(return, 4096) fn imp_wm_bx() -> u64 {
    if imp_wm_box == 0 { exit(95); }
    return imp_wm_box;
}
@halts("unreviewed") @span(return, WM_PAY) fn imp_wm_py() -> u64 {
    if imp_wm_pay == 0 { exit(95); }
    return imp_wm_pay;
}

// Builder: posts the block just decoded from raw (rl bytes, its hints in
// imp_hint) to the persistent workers; 1 posted (imp_execute then commits
// their records), else 0 (it runs alone).
@nondeterministic("hands a build to the warm workers over shared memory, probing the other builder's process and forking and reaping (wait4) a child that ends the previous build; a refused hand runs the build serially") @halts("unreviewed") fn imp_wm_hand(raw: u64, rl: u64) -> u64 {
    imp_wm_pend = 0;
    if imp_wm == 0 || imp_wm_box == 0 || imp_px_pool == 0 || imp_px_role != 0 || imp_px_w == 0 || imp_px_mem == 0 {
        return 0;
    }
    let n = pool_l(fld(0, B_TXS));
    if n < imp_px_min || n > IMP_MAX_TX || n == 0 {
        return 0;
    }
    let nh = 0;
    if imp_hint_n == n {
        nh = n;
    }
    if rl > WM_PAY {
        return 0;
    }
    let pad = (rl + 7) / 8 * 8;
    if WM_RAW + pad + 21 * nh > WM_PAY {
        return 0;
    }
    if imp_px_hot(fld(0, B_TXS), n) != 0 {
        return 0;                    // imp_execute1 runs it serially: the workers would only spend the cores
    }
    let bx = imp_wm_bx();
    let me = nd_getpid();
    let hp = load64(bx + 32);
    if load64(bx + 40) != 0 && hp != me && imp_wm_alive(hp) == 1 {
        // another builder's committer still reads the headers (the
        // speculative child): this build runs alone
        imp_wm_held = wadd(imp_wm_held, 1);
        imp_wm_miss = wadd(imp_wm_miss, 1);
        return 0;
    }
    let g0 = load64(bx);
    if imp_wm_idle(g0, WM_IDLE_MS) == 0 {
        imp_wm_miss = wadd(imp_wm_miss, 1);
        return 0;
    }
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        ipx_hclear(k);
        k = k + 1;
    }
    let g = wadd(g0, 1);
    let p = imp_wm_py();
    store64(p, g);
    store64(p + 8, rl);
    store64(p + 16, nh);
    store64(p + 24, imp_b_defer);
    store64(p + 32, 0);
    mem_copy(p + 40, imp_p_hash, 32);
    if imp_b_preal != 0 {
        store64(p + 32, 1);
        mem_copy(p + 72, imp_b_preal, 32);
    }
    mem_copy(p + WM_RAW, raw, rl);
    if nh > 0 {
        mem_copy(wadd(p, WM_RAW + pad), imp_hint, 21 * nh);
    }
    store64(bx, g);
    store64(bx + 24, imp_now_us());
    store64(bx + 32, me);
    store64(bx + 40, g);             // held until imp_wm_done (imp_wm_done1 when reaped)
    store64(bx + 8, g);              // last: the workers take it
    imp_px_pgen = g;
    imp_wm_pend = 1;
    imp_wm_g = g;
    imp_wm_hands = wadd(imp_wm_hands, 1);
    if tcy_wm() == 1 {
        // a builder that posted generation g - 1 ends its build now, as
        // the speculative child did after the validator's post
        let pid = nd_fork();
        if pid == 0 {
            imp_wm_g = wsub(g, 1);
            imp_wm_done();
            syscall6(60, 0, 0, 0, 0, 0, 0);
        }
        if slt(pid, 0) == 0 {
            syscall6(61, pid, bufaddr(imp_px_st), 0, 0, 0, 0);
        }
    } else if tcy_wm() == 2 {
        store64(bx + 16, g);         // left at once: the committer runs the block itself
    }
    return 1;
}

// 1 while process pid exists (kill(2) with signal 0).
@total fn imp_wm_alive(pid: u64) -> u64 {
    if pid == 0 || syscall6(62, pid, 0, 0, 0, 0, 0) == wsub(0, 3) {
        return 0;                    // ESRCH
    }
    return 1;
}

// Builder, after the build's imp_execute: the workers leave what is left
// of its own build (never a later generation another builder posted).
@run(report) @total fn imp_wm_done() -> u64 {
    if imp_wm_box != 0 && imp_wm_pend == 1 {
        let bx = imp_wm_bx();
        store64(bx + 16, imp_wm_g);
        if load64(bx + 32) == nd_getpid() && load64(bx + 40) == imp_wm_g {
            store64(bx + 40, 0);
        }
    }
    imp_wm_pend = 0;
    return 0;
}

// The verifier, reaping its speculative builder pid: the workers leave
// the rest of that child's warm build, if it still holds them.
@total fn imp_wm_done1(pid: u64) -> u64 {
    if imp_wm_box != 0 && pid != 0 {
        let bx = imp_wm_bx();
        let g = load64(bx + 40);
        if load64(bx + 32) == pid && g != 0 {
            store64(bx + 16, g);
            store64(bx + 40, 0);
        }
    }
    return 0;
}

// Worker: 1 when the build it runs was abandoned.
@total fn imp_wm_quit() -> u64 {
    if imp_wm_cur == 0 {
        return 0;
    }
    if load64(imp_wm_bx() + 16) == imp_wm_cur {
        return 1;
    }
    return 0;
}

// Persistent worker w finished the block handed to it (or died): 1.
@halts("unreviewed") fn imp_px_pdone(w: u64) -> u64 {
    if w >= PX_MAXW {
        px_exit(95);
        return 1;
    }
    let d = load64(imp_px_slots() + PX_DONE_OFF + 8 * w);
    if (d >> 1) == imp_px_pgen {
        if (d & 1) == 1 {
            imp_px_bad = 1;
        }
        return 1;
    }
    let pid = imp_px_pid[w];
    if pid == 0 || syscall6(61, pid, bufaddr(imp_px_st), 1, 0, 0, 0) == pid {
        px_gone(w);
        imp_px_bad = 1;
        return 1;
    }
    return 0;
}

@total fn imp_px_us() -> u64 {
    if imp_px_tim == 0 || imp_px_tim == 3 {
        return 0;
    }
    return imp_px_clkc();
}

// TL_PAR_TIME's clock (us): 1 monotonic, 2 and 3 the thread's CPU time
var imp_px_ck: [u8; 16];
@total fn imp_px_clkc() -> u64 {
    let c = 1;
    if imp_px_tim >= 2 {
        c = 3;                   // CLOCK_THREAD_CPUTIME_ID
    }
    syscall6(228, c, bufaddr(imp_px_ck), 0, 0, 0, 0);
    let ts = bufaddr(imp_px_ck);
    return wadd(wmul(load64(ts), 1000000), load64(ts + 8) / 1000);
}

// ---- stage timers (TL_STAGES=1, read at imp_init) ---------------------------
// imp_st_mark(i) adds the time since the previous mark to stage i (us); the
// follower marks decode, header and body around imp_execute1's own marks
// (senders, pre-execution, txs, block end, receipts root, state root) and
// commit and snapshot after, and its summary gives each stage's total in ms
// (imp_st_summary: st_<stage>_ms=). Off, a mark is one load and a branch.
const ST_IO = 0;      // between blocks: the Y file read, sender hints, blk line
const ST_DEC = 1;     // block RLP decode
const ST_HDR = 2;     // header seal and checks
const ST_BODY = 3;    // body checks (transactions root)
const ST_SND = 4;     // sender recovery (or hints)
const ST_PRE = 5;     // pre-execution, payment lanes, state and trie begin
const ST_EXEC = 6;    // the txs: execution and receipts
const ST_END = 7;     // lanes end, exec_block_end
const ST_RROOT = 8;   // receipts root
const ST_SROOT = 9;   // state root
const ST_COMMIT = 10; // state commit, advance, ring
const ST_SNAP = 11;   // snapshot write (P lines)
const ST_N = 12;
var imp_st_on: u64;
var imp_st_t: u64;
var imp_st: [u64; 12];
var imp_st_k: [u8; 16] = "TL_STAGES=";
var imp_st_hx: [u8; 8] = " st_hx=";
// imp_execute1's senders (node/val_glue.tl's vx line snd=, which zeroes
// them): taken from hints, recovered here, left to TL_PAR's workers, and
// the us of the sender loop and of hd_ftk_block after it
var imp_sn_hint: u64;
var imp_sn_rec: u64;
var imp_sn_px: u64;
var imp_sn_us: u64;
var imp_sn_ftk: u64;
var imp_wb_tx: u64;      // TL_WBTX=1: write back per tx (tempo.tl tp_bat off)
var imp_wb_k1: [u8; 8] = "TL_WBTX=";
var imp_st_lbl: [u8; 128] = " st_io st_dec st_hdr st_body st_snd st_pre st_exec st_end st_rroot st_sroot st_commit st_snap";

@total fn imp_st_mark(i: u64) -> u64 {
    // imp_st_mark(i) ends stage i: the tracer's state is the stage after it
    // (kind 1 + its ST_ index; after ST_COMMIT the next block's ST_IO)
    if cr_on != 0 {
        let nk = wadd(i, 2);
        if i >= ST_COMMIT {
            nk = 1;
        }
        cr_ev(nk, 0);
    }
    if imp_st_on == 0 {
        return 0;
    }
    let t = imp_now_us();
    if imp_st_t != 0 && i < ST_N {
        imp_st[i] = wadd(imp_st[i], wsub(t, imp_st_t));
    }
    imp_st_t = t;
    return 0;
}

@total fn imp_st_summary() -> u64 {
    if imp_st_on == 0 {
        return 0;
    }
    let s = bufaddr(imp_st_lbl);
    let i = 0;
    let q = 0;
    while i < ST_N && q < 96 fuel 16 {
        let e = q + 1;
        let k = 0;
        while k < 31 && e < 128 && imp_st_lbl[e] != ' ' && imp_st_lbl[e] != 0 fuel 32 {
            e = e + 1;
            k = k + 1;
        }
        let len = wsub(e, q);
        imp_px_put(mem_sl(s, 128, q, len), len);
        put('_');
        put('m');
        put('s');
        put('=');
        put_num(imp_st[i] / 1000);
        q = e;
        i = i + 1;
    }
    // recoveries hd_aa took from hints (handler.tl hd_hx)
    imp_px_put(mem_sl(bufaddr(imp_st_hx), 8, 0, 7), 7);
    put_num(hd_hx_hit);
    return 0;
}

// The summary's parallel fields (with TL_PAR only): blocks run in parallel,
// records replayed, txs run on the committer.
// Word k (< 4) of worker w's block-mean record in the shared block imp_wm_box.
@halts("unreviewed") fn imp_wm_ld(w: u64, k: u64) -> u64 {
    if w >= PX_MAXW || k >= 4 {
        rt_fatal(70);
        return 0;
    }
    let bx = imp_wm_bx();
    return load64(bx + 1024 + 32 * w + 8 * k);
}

@total fn imp_px_summary() -> u64 {
    if imp_px_w == 0 {
        return 0;
    }
    let s = bufaddr(imp_px_lbl);
    imp_px_put(mem_sl(s, 128, 0, 12), 12);
    put_num(imp_px_blocks);
    imp_px_put(mem_sl(s, 128, 12, 9), 9);
    put_num(imp_px_rep);
    imp_px_put(mem_sl(s, 128, 21, 9), 9);
    put_num(imp_px_run);
    imp_px_put(mem_sl(s, 128, 30, 13), 13);
    put_num(imp_px_tw);
    imp_px_put(mem_sl(s, 128, 43, 15), 15);
    put_num(imp_px_tc);
    imp_px_put(mem_sl(s, 128, 58, 14), 14);
    put_num(imp_px_tl);
    imp_px_put(mem_sl(s, 128, 72, 8), 8);
    put_num(imp_px_wr);
    imp_px_put(mem_sl(s, 128, 80, 8), 8);
    put_num(imp_px_wx);
    imp_px_put(mem_sl(s, 128, 88, 8), 8);
    put_num(exec_par_stat(0));
    imp_px_put(mem_sl(s, 128, 96, 8), 8);
    put_num(exec_par_stat(1));
    imp_px_put(mem_sl(s, 128, 104, 10), 10);
    put_num(exec_par_stat(2));
    imp_px_put(mem_sl(s, 128, 114, 9), 9);
    put_num(exec_par_stat(3));
    imp_px_put(mem_sl(bufaddr(imp_px_lbl2), 16, 0, 9), 9);
    put_num(imp_px_ndiv);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl3), 16, 0, 10), 10);
    put_num(imp_px_nfast);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl6), 16, 0, 11), 11);
    put_num(exec_par_stat(7));

    imp_px_put(mem_sl(bufaddr(imp_px_lbl4), 16, 0, 13), 13);
    put_num(imp_px_troot);
    imp_px_wfold();
    imp_px_put(mem_sl(bufaddr(imp_px_lbl7), 64, 0, 13), 13);
    put_num(imp_px_wmax);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl7), 64, 13, 13), 13);
    put_num(imp_px_wmin);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl7), 64, 26, 12), 12);
    put_num(imp_px_nmax);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl7), 64, 38, 12), 12);
    put_num(imp_px_nmin);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl7), 64, 50, 9), 9);
    put_num(imp_px_nhot);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl8), 32, 0, 10), 10);
    put_num(imp_px_n1nap);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl8), 32, 10, 10), 10);
    put_num(imp_px_n1late);
    imp_px_put(mem_sl(bufaddr(imp_px_lbl8), 32, 20, 10), 10);
    put_num(imp_px_n1self);
    if imp_px_tim != 0 {
        imp_px_put(mem_sl(bufaddr(imp_px_lbl5), 64, 0, 13), 13);
        put_num(imp_px_tm);
        imp_px_put(mem_sl(bufaddr(imp_px_lbl5), 64, 13, 12), 12);
        put_num(imp_px_ts);
        imp_px_put(mem_sl(bufaddr(imp_px_lbl5), 64, 25, 13), 13);
        put_num(imp_px_trc);
        imp_px_put(mem_sl(bufaddr(imp_px_lbl5), 64, 38, 13), 13);
        put_num(imp_px_tfk);
    }
    if imp_wm == 1 {
        imp_px_put(mem_sl(bufaddr(imp_wm_lbl), 64, 0, 10), 10);
        put_num(imp_wm_hands);
        imp_px_put(mem_sl(bufaddr(imp_wm_lbl), 64, 10, 9), 9);
        put_num(imp_wm_miss);
        // each worker's mean per build: post to its first transaction,
        // its decode and overlay, its run
        let a = 0;
        let b = 0;
        let c = 0;
        let m = 0;
        let w = 0;
        while w < imp_px_w && imp_wm_box != 0 fuel PX_MAXW {
            a = wadd(a, imp_wm_ld(w, 0));
            b = wadd(b, imp_wm_ld(w, 1));
            c = wadd(c, imp_wm_ld(w, 2));
            m = wadd(m, imp_wm_ld(w, 3));
            w = w + 1;
        }
        if m == 0 {
            m = 1;
        }
        imp_px_put(mem_sl(bufaddr(imp_wm_lbl), 64, 19, 11), 11);
        put_num(a / m);
        imp_px_put(mem_sl(bufaddr(imp_wm_lbl), 64, 30, 11), 11);
        put_num(b / m);
        imp_px_put(mem_sl(bufaddr(imp_wm_lbl), 64, 41, 11), 11);
        put_num(c / m);
    }
    return 0;
}

@halts("unreviewed") @span(p, n) fn imp_px_put(p: u64, n: u64) -> u64 {
    if n > 64 {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 64 {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}
var imp_px_env: [u8; 24] = "/proc/self/environ";
var imp_px_k1: [u8; 8] = "TL_PAR=";
var imp_px_k2: [u8; 16] = "TL_PAR_MIN=";
var imp_px_k4: [u8; 16] = "TL_PAR_AFF=";
var imp_px_k5: [u8; 16] = "TL_PAR_BUILD=";
var imp_nc_k: [u8; 16] = "TL_NOCOW=";

// par_ahead.tl pax_owner: the word a TL_PARX transaction's owner is taken
// from (s, its sender's first 8 bytes, but for a 0x76 transaction on a
// 2D nonce: a lone TIP-20 transfer or mint's recipient, else s xor its
// nonce key).
@total fn imp_px_owner(t: u64, s: u64) -> u64 {
    if TxType(pool_o(t)) != TxType.Tempo {
        return s;
    }
    let c = pool_v(t);
    let nk = fld(c, T_NONCE_KEY);
    let n = pool_l(nk);
    if n == 0 || n > 32 {
        return s;
    }
    let p = pool_span(nk, n);
    let x = 0;
    let ff = 1;
    let i = 0;
    while i < n fuel 32 {
        let b = load8(p + i);
        if b != 255 {
            ff = 0;
        }
        x = x ^ (b << (8 * (i % 8)));
        i = i + 1;
    }
    if ff == 1 && n == 32 {
        return s;
    }
    let cs = fld(c, 4);
    if pool_l(cs) == 1 {
        let call = pool_v(cs);
        let inp = fld(call, 2);
        let il = pool_l(inp);
        if imp_to_tip20(fld(call, 0)) == 1 && il >= 68 {
            let q = pool_span(inp, il);
            let sel = (load8(q) << 24) | (load8(q + 1) << 16) | (load8(q + 2) << 8) | load8(q + 3);
            if sel == 0x40c10f19 || sel == 0xa9059cbb || sel == 0x95777d59 || sel == 0xe44f0b12 {
                return load64(q + 16);
            }
        }
    }
    return s ^ x;
}

// ---- TL_PX_SCHED: conflict groups for TL_PARX (exec/par_ahead.tl) ----
// Phase 1 notes, per window transaction, the keys it is predicted to touch
// (imp_px_keys, PXS_EW words in a shared side table): word 0 its flags,
// words 1..3 key words (an address hashed, low 2 bits PXS_E or PXS_A; or
// from T8, for a spec-defined TIP-20 call, gen0's footprint's: imp_pxf_call,
// a word at the caller's parameter PXF_C until worker 0 resolves it). The
// sender's key comes from the header once it is recovered. An exact key
// (PXS_E) is one a record reads as a value: the sender's nonce and balance,
// a transferFrom's owner, a contract a call goes to. An additive key
// (PXS_A) is a TIP-20 credit (a delta window: records replay it on any
// value). Two transactions conflict when one reads exactly what the other
// wrote before it, so worker 0 (imp_px_sched) joins, slice by slice, every
// transaction touching a key up to that key's last exact use in the slice
// (union-find; credits after it stay apart) and hands each group whole to
// one worker, in order. A group goes to the worker an exact key of it (or a
// credit to a known sender) went to earlier in the window, since a worker's
// state holds only its own writes until the window ends; else to the least
// loaded worker. Groups and pins stop at TL_PX_SCHED_CAP percent of a
// worker's fair share of the slice.
const PXS_EW = 4;
const PXS_E = 1;
const PXS_A = 2;
const PXS_NOSND = 2;     // flags: a 2D nonce (it reads the sender's account, bumps no nonce)
const PXS_SBX = 8;       // flags: the sender's balance is read as a value (else only in delta windows)
const PXS_NK = 6510615555426900560;  // xored into the sender's key for its nonce
const PXS_EXP = 4;       // flags: an expiring nonce (one ring every sender shares)
const PXS_FMINT = 16;    // flags: a TIP-20 mint (TL_PX_SDUMP diagnostics)
const PXS_FBURN = 32;    // flags: a TIP-20 burn (TL_PX_SDUMP diagnostics)
var pxs_sx: u64;         // TL_PX_SDUMP + 1 once read
var pxs_k1: [u8; 16] = "TL_PX_SDUMP=";
var pxs_ob: u64;
var pxs_on: u64;

// TL_PX_SDUMP (diagnostics, default 0): 1 each slice's groups to stderr
// (imp_pxs_dump), 2 each refused record's predicted flags (imp_pxs_why).
@total fn imp_pxs_sx() -> u64 {
    if pxs_sx == 0 {
        pxs_sx = wadd(imp_env(bufaddr(pxs_k1), 12, 0), 1);
    }
    return wsub(pxs_sx, 1);
}

// The control page's transactions-root words (exec/par_ahead.tl, before
// the headers): window g's block i < IMP_PA_TRB at word (g % 2) *
// IMP_PA_TRB + i holds g once a worker matched its transactions root.
const IMP_PA_TROOT = 4096;
const IMP_PA_TRB = 1024;

// TL_PARX phase 1 on decoded block 0 (exec/par_ahead.tl pax_blk): with
// keys 1 its fork for the keys of its transactions; with root 1, 1 when its
// transactions root matches its header's.
@total fn imp_pa_blk(keys: u64, root: u64) -> u64 {
    if keys == 1 {
        imp_px_kblk(0);
    }
    let txs = fld(0, B_TXS);
    if root == 0 || pool_l(txs) == 0 || imp_list_root(txs, 1, imp_root_m()) != IfRes.Ok {
        return 0;
    }
    let tr = fld(imp_inner(fld(0, 0)), I_TX_ROOT);
    if pool_l(tr) != 32 {
        return 0;
    }
    return mem_eq(pool_span(tr, 32), imp_root_m(), 32);
}

// The committer (imp_body): 1 when a worker matched this window block's
// transactions root.
@total fn imp_pa_txok() -> u64 {
    if imp_pa_on == 0 || imp_pa_bi >= IMP_PA_TRB {
        return 0;
    }
    let a = imp_pa_at(IMP_PA_TROOT + 8 * ((imp_pa_gen % 2) * IMP_PA_TRB + imp_pa_bi), 8);
    if load64(a) != imp_pa_gen {
        return 0;
    }
    return 1;
}

// Phase 1 (exec/par_ahead.tl pax_p1): the fork of the block at parse
// slot blk decides the keys of its transactions (a worker's gas_tempo is
// the block it last ran, or none yet).
var pxs_t8v: u64;        // 1 + (the block is at T8 or later); 0 none yet
@total fn imp_px_kblk(blk: u64) -> u64 {
    pxs_t8v = 1;
    if hf_at(imp_hf_at(imp_u(fld(blk, 0), I_TIMESTAMP)), Hardfork.T8) {
        pxs_t8v = 2;
    }
    return 0;
}

@total fn imp_pxs_t8() -> u64 {
    if pxs_t8v != 0 {
        return pxs_t8v - 1;
    }
    if tempo_at(Fork.T8) {
        return 1;
    }
    return 0;
}

@halts("unreviewed") @span(return, 1048576) fn pxs_obm() -> u64 {
    if pxs_ob == 0 { exit(95); }
    return pxs_ob;
}
@total fn imp_pxs_oc(c: u64) -> u64 {
    if pxs_ob == 0 {
        pxs_ob = nd_mmap(1048576);
    }
    let b = pxs_obm();
    let o = pxs_on;
    if o < 1048576 {
        store8(b + o, c & 255);
        pxs_on = o + 1;
    }
    return 0;
}

@total fn imp_pxs_onum(x: u64) -> u64 {
    let d = 1;
    let j = 0;
    while j < 19 && d <= x / 10 fuel 19 {
        d = wmul(d, 10);
        j = j + 1;
    }
    j = 0;
    while d > 0 && j < 20 fuel 20 {
        imp_pxs_oc(48 + (x / d) % 10);
        d = d / 10;
        j = j + 1;
    }
    return 0;
}

@total fn imp_pxs_oflush() -> u64 {
    let n = pxs_on;
    if n > 0 && n <= 1048576 && pxs_ob != 0 {
        let b = pxs_obm();
        syscall6(1, 2, b, n, 0, 0, 0);
    }
    pxs_on = 0;
    return 0;
}
const PXS_HCAP = 1048576;
const PXS_TXW = 16;      // words per slice transaction: 6 keys, 6 key slots, parent, size, pin, worker
const PXS_NONE = 18446744073709551615;
var pxs_ht: u64;
var pxs_arr: u64;
var pxs_used: u64;
var pxs_ss: u64;
var pxs_rr: u64;
var pxs_ld: [u64; 64];
var pxs_cut: u64;        // TL_PX_W0CUT (par_ahead.tl): worker 0, which groups, takes this percent less than an even share
var pxs_ntx: u64;
var pxs_ngrp: u64;
var pxs_nmax: u64;
var pxs_npin: u64;
var pxs_nref: u64;
var pxs_lbl: [u8; 64] = " parx_sched= parx_sgrp= parx_smax= parx_spin= parx_sref=";

// The key word of the 20-byte address at a with flag f.
@total @span(a, 20) fn imp_pxs_hash(a: u64, f: u64) -> u64 {
    let h = wmul(load64(a) ^ 0x6A09E667F3BCC908, 0x9E3779B97F4A7C15);
    h = h ^ (h >> 29);
    h = wmul(h ^ load64(a + 8), 0x9E3779B97F4A7C15);
    h = h ^ (h >> 29);
    h = wmul(h ^ load64(a + 12), 0x9E3779B97F4A7C15);
    h = h ^ (h >> 31);
    h = h & 18446744073709551612;
    if h == 0 {
        h = 4;
    }
    return h | f;
}

// f: PXS_E or PXS_A, plus 8 for the token's total supply rather than an
// account at a.
@total @span(e, 32, a, 20) fn imp_pxs_put(e: u64, nk: u64, a: u64, f: u64) -> u64 {
    if nk >= PXS_EW {
        return nk;
    }
    let h = imp_pxs_hash(a, f & 3);
    if (f & 8) != 0 {
        h = (wmul(h | 3, 0xD6E8FEB86659FD93) & 18446744073709551612) | (f & 3);
        if (h >> 2) == 0 {
            h = h | 4;
        }
    }
    store64(e + 8 * nk, h);
    return nk + 1;
}

// The keys of one call (to, input) from key word nk: the next free word,
// plus 16 when the call is not a TIP-20 transfer (the fee token is not
// inferred from it) and 32 when it reads the sender's balance as a value.
@total @span(e, 32) fn imp_pxs_call(to: u64, inp: u64, e: u64, nk: u64) -> u64 {
    if pool_p(to) == 0 || pool_l(to) != 20 {
        return nk | 16;
    }
    let ta = pool_span(to, 20);
    if imp_is_tip20(ta) == 1 {
        let il = pool_l(inp);
        if il < 36 {
            return nk | 16;
        }
        let q = pool_span(inp, il);
        let g = imp_pxf_gen(imp_pxf_mode(), ta, q, il, e, nk);
        if g != PXS_NONE {
            return g;
        }
        let sel = (load8(q) << 24) | (load8(q + 1) << 16) | (load8(q + 2) << 8) | load8(q + 3);
        let q16 = q + 16;
        if sel == 0xa9059cbb || sel == 0x95777d59 {
            if imp_pxs_t8() == 0 {
                // before T8 a transfer reads the sender's balance as a value
                return imp_pxs_put(e, nk, q16, PXS_A) | 32;
            }
            return imp_pxs_put(e, nk, q16, PXS_A);
        }
        if sel == 0x40c10f19 || sel == 0xe44f0b12 {
            // a mint adds to the total supply (a capped delta window) and,
            // from T8, credits the recipient in a delta window (before T8
            // the recipient's balance is set as a value)
            let mf = PXS_E;
            if imp_pxs_t8() == 1 {
                mf = PXS_A;
            }
            let k_1 = imp_pxs_put(e, nk, q16, mf);
            return imp_pxs_put(e, k_1, ta, PXS_A | 8) | 16 | 64;
        }
        if sel == 0x42966c68 || sel == 0x38f23b0b {
            // a burn debits the sender and the total supply in delta
            // windows (pc_tip20.tl np_lg_burn); before T8 its rewards step
            // reads the sender's balance as a value
            if imp_pxs_t8() == 1 {
                return imp_pxs_put(e, nk, ta, PXS_A | 8) | 16 | 128;
            }
            return imp_pxs_put(e, nk, ta, PXS_A | 8) | 48 | 128;
        }
        if sel == 0xec0cf3dc || sel == 0x9803f216 {
            // burnBlocked and burnAt debit from (the first argument) and
            // the total supply in delta windows (pc_tip20.tl np_lg_burn);
            // before T8 the rewards step reads from's balance as a value
            let bf = PXS_E;
            if imp_pxs_t8() == 1 {
                bf = PXS_A;
            }
            let k_2 = imp_pxs_put(e, nk, q16, bf);
            return imp_pxs_put(e, k_2, ta, PXS_A | 8) | 16 | 128;
        }
        if sel == 0x23b872dd || sel == 0x929c2539 {
            if il >= 68 {
                let k_3 = imp_pxs_put(e, nk, q16, PXS_E);
                return imp_pxs_put(e, k_3, q + 48, PXS_A) | 16;
            }
        }
        return nk | 16;
    }
    return imp_pxs_put(e, nk, ta, PXS_E) | 16;
}

// Phase 1 (exec/par_ahead.tl pax_keys): the predicted keys of parse slot t
// into the PXS_EW words at e.
@halts("unreviewed") @span(e, 32) fn imp_px_keys(t: u64, e: u64) -> u64 {
    store64(e + 8, 0);
    store64(e + 16, 0);
    store64(e + 24, 0);
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    let fl = 1;
    let nk = 1;
    if ty == TxType.Tempo {
        let nkf = fld(c, T_NONCE_KEY);
        let n = pool_l(nkf);
        let twod = 0;
        if n > 0 && n <= 32 {
            let p = pool_span(nkf, n);
            let ff = 1;
            let i = 0;
            while i < n fuel 32 {
                if load8(p + i) != 255 {
                    ff = 0;
                }
                i = i + 1;
            }
            if ff == 1 && n == 32 {
                fl = fl | PXS_EXP;
            } else {
                twod = 1;
            }
        }
        let cs = fld(c, 4);
        let m = pool_l(cs);
        if m > IMP_MAX_TX {
            rt_fatal(97);
            return 0;
        }
        let c0 = pool_v(cs);
        let k = 0;
        while k < m fuel IMP_MAX_TX {
            let call = wadd(c0, k);
            let r_1 = imp_pxs_call(fld(call, 0), fld(call, 2), e, nk);
            if (r_1 & 32) != 0 {
                fl = fl | PXS_SBX;
            }
            if (r_1 & 64) != 0 {
                fl = fl | PXS_FMINT;
            }
            if (r_1 & 128) != 0 {
                fl = fl | PXS_FBURN;
            }
            nk = r_1 & 15;
            k = k + 1;
        }
        if twod == 1 {
            fl = fl | PXS_NOSND;
        }
    } else {
        let ito = 3;
        let iin = 5;
        if ty == TxType.Eip2930 {
            ito = 4; iin = 6;
        } else if ty == TxType.Eip1559 || ty == TxType.Eip7702 {
            ito = 5; iin = 7;
        }
        let r_2 = imp_pxs_call(fld(c, ito), fld(c, iin), e, nk);
        if (r_2 & 32) != 0 {
            fl = fl | PXS_SBX;
        }
        if (r_2 & 64) != 0 {
            fl = fl | PXS_FMINT;
        }
        if (r_2 & 128) != 0 {
            fl = fl | PXS_FBURN;
        }
    }
    store64(e, fl);
    return 0;
}

// ---- generated footprints for phase 1 (TL_PX_FP, default 1) ----
// From T8 the keys of a spec-defined TIP-20 call (transfer, transferFrom,
// mint, burn, their memo forms, burnBlocked, burnAt, approve) come from
// gen0's footprints of the op it runs (tlg_tip20_core_fp: examples/
// tip20_core.tl, whose ops move the balances; approve's cell, allowances,
// is tip20_node's and the same, so its op is tip20_core's too), not from
// the hand-written cases of imp_pxs_call (which TL_PX_FP=0 keeps, as
// before T8, whose rewards step reads balances as values). An entry the op writes nowhere (class 1) is no key; an exact one
// (class 3) is PXS_E, and so is an additive one the node reads directly
// (it keeps delta windows only behind a host: flags bit 16); an additive
// one through a host is PXS_A, and when its key is an address (flags bit
// 64) it is that holder's account word, imp_pxs_hash's, as the sender's
// balance and the hand-written cases key it: a contract a later call runs
// may read its own balance as a value, which the call's exact account word
// then joins; the caller's own is the header's, so none (TL_PX_FP=2,
// diagnostics: the slot's word instead). Any other key's word is the same
// function of the slot whatever named it: imp_pxf_fin of a linear sum (mod 2^59) of the
// account's, the binding's word id's and the two key words' hashes, with
// no keccak (phase 1 asks for no slots). Phase 1 does not know the sender
// yet, so a key at the caller's parameter (the plain forms' from, the
// spender, approve's owner) is left with that key word zero and stored as
// PXS_C: (sum << 5) | (k1 the caller) << 4 | (k0 the caller) << 3 | exact
// << 2 | 3; worker 0 (imp_px_sched, pass 1) adds the caller's share from
// the header's sender (imp_pxf_res), so allowance[owner][spender] is one
// word whether approve's caller or transferFrom's named it.
const PXF_MAX = 48;          // entries a footprint here may hold (tlg_tip20_core_FP_MAX)
const PXF_C = 3;
const PXF_M59 = 576460752303423487;
const PXF_K0 = 0x9E3779B97F4A7C15;
const PXF_K1 = 0xC2B2AE3D27D4EB4F;
const PXF_KW = 0x165667B19E3779F9;
var pxf_on: u64;             // 1 once TL_PX_FP is read
var pxf_mv: u64;             // TL_PX_FP
var pxf_k1: [u8; 16] = "TL_PX_FP=";
var pxf_a: [u8; 256];        // the op's arguments
var pxf_out: [u8; 6144];     // its footprint (PXF_MAX entries)
var pxf_w: [u8; 32];
var pxf_z: u64;              // the hash of the zero word, once pxf_zk
var pxf_zk: u64;
var pxf_op: u64;
var pxf_cp: u64;             // the caller's parameter (PXS_NONE: none)
var pxf_rf: u64;             // imp_pxs_call's flags for the call

@total fn imp_pxf_mode() -> u64 {
    if pxf_on == 0 {
        pxf_mv = imp_env(bufaddr(pxf_k1), 9, 1);
        pxf_on = 1;
    }
    return pxf_mv;
}

// The hash of the 32 bytes at p.
@total @span(p, 32) fn imp_pxf_h32(p: u64) -> u64 {
    let h = 0x6A09E667F3BCC908;
    let i = 0;
    while i < 4 fuel 4 {
        h = wmul(h ^ load64(p + 8 * i), 0x9E3779B97F4A7C15);
        h = h ^ (h >> 29);
        i = i + 1;
    }
    return h;
}

// The hash of the 20-byte address at a, as its key word (left-padded).
@total @span(a, 20) fn imp_pxf_h20(a: u64) -> u64 {
    let w = bufaddr(pxf_w);
    store64(w, 0);
    store64(w + 8, 0);
    mem_copy(w + 12, a, 20);
    return imp_pxf_h32(w);
}

@total fn imp_pxf_zh() -> u64 {
    if pxf_zk == 0 {
        let w = bufaddr(pxf_w);
        let i = 0;
        while i < 4 fuel 4 {
            store64(w + 8 * i, 0);
            i = i + 1;
        }
        pxf_z = imp_pxf_h32(w);
        pxf_zk = 1;
    }
    return pxf_z;
}

// The key word of linear sum v: exact (PXS_E) or additive (PXS_A).
@total fn imp_pxf_fin(v: u64, ex: u64) -> u64 {
    let h = v & PXF_M59;
    h = wmul(h ^ (h >> 31), 0xBF58476D1CE4E5B9);
    h = h ^ (h >> 27);
    h = wmul(h, 0x94D049BB133111EB);
    h = h ^ (h >> 31);
    h = h & 18446744073709551612;
    if h == 0 {
        h = 4;
    }
    if ex != 0 {
        return h | PXS_E;
    }
    return h | PXS_A;
}

// Worker 0: the key word of PXS_C word x for the sender at snd (20 bytes).
@total @span(snd, 20) fn imp_pxf_res(x: u64, snd: u64) -> u64 {
    let v = x >> 5;
    let d = wsub(imp_pxf_h20(snd), imp_pxf_zh());
    if (x & 8) != 0 {
        v = wadd(v, wmul(PXF_K0, d));
    }
    if (x & 16) != 0 {
        v = wadd(v, wmul(PXF_K1, d));
    }
    return imp_pxf_fin(v, (x >> 2) & 1);
}

// The call inp[0..n] to a TIP-20 as a spec-defined op: 1 with pxf_op,
// pxf_cp, pxf_rf and its arguments at pxf_a (the caller's left
// zero), else 0.
@total @span(inp, n) fn imp_pxf_dec(inp: u64, n: u64) -> u64 {
    if n < 36 {
        return 0;
    }
    let sel = (load8(inp) << 24) | (load8(inp + 1) << 16) | (load8(inp + 2) << 8) | load8(inp + 3);
    let a = bufaddr(pxf_a);
    let z = 0;
    while z < 32 fuel 32 {
        store64(a + 8 * z, 0);
        z = z + 1;
    }
    pxf_cp = 0;
    pxf_rf = 16;
    if sel == 0xa9059cbb || sel == 0x95777d59 {
        // transfer(from = caller, to, amount)
        pxf_op = tlg_tip20_core_O_transfer;
        pxf_rf = 0;
        w_from_be(a + 32, inp + 16, 0, 20);
    } else if (sel == 0x23b872dd || sel == 0x929c2539) && n >= 68 {
        // transfer_from(spender = caller, from, to, amount)
        pxf_op = tlg_tip20_core_O_transfer_from;
        w_from_be(a + 32, inp + 16, 0, 20);
        w_from_be(a + 64, inp + 48, 0, 20);
    } else if sel == 0x40c10f19 || sel == 0xe44f0b12 {
        // mint(to, amount)
        pxf_op = tlg_tip20_core_O_mint;
        pxf_cp = PXS_NONE;
        pxf_rf = 16 | 64;
        w_from_be(a, inp + 16, 0, 20);
    } else if sel == 0x42966c68 || sel == 0x38f23b0b {
        // burn(from = caller, amount)
        pxf_op = tlg_tip20_core_O_burn;
        pxf_rf = 16 | 128;
    } else if sel == 0xec0cf3dc || sel == 0x9803f216 {
        // burnBlocked and burnAt: burn(from = the first argument, amount)
        pxf_op = tlg_tip20_core_O_burn;
        pxf_cp = PXS_NONE;
        pxf_rf = 16 | 128;
        w_from_be(a, inp + 16, 0, 20);
    } else if sel == 0x095ea7b3 {
        // approve(owner = caller, spender, amount): tip20_node's op, whose
        // cell is tip20_core's (allowances at slot 10, written by =)
        pxf_op = tlg_tip20_core_O_approve;
        w_from_be(a + 32, inp + 16, 0, 20);
    } else {
        return 0;
    }
    return 1;
}

// The footprint of the decoded op at token c20 into pxf_out (slots when
// sl): its entries.
@total @span(c20, 20) fn imp_pxf_fp(c20: u64, sl: u64) -> u64 {
    if tlg_tip20_core_FP_MAX > PXF_MAX {
        return 0;
    }
    return tlg_tip20_core_fp(pxf_op, c20, bufaddr(pxf_a), bufaddr(pxf_out), sl);
}

// Phase 1: the keys of the TIP-20 call inp[0..n] at token c20 into
// side-table words at e from nk (exact keys first), with imp_pxs_call's
// flags; PXS_NONE when it is no spec-defined op.
@total @span(c20, 20, inp, n, e, 32) fn imp_pxf_call(c20: u64, inp: u64, n: u64, e: u64, nk: u64) -> u64 {
    if imp_pxf_dec(inp, n) == 0 {
        return PXS_NONE;
    }
    let m = imp_pxf_fp(c20, 0);
    let pass = 0;
    while pass < 2 fuel 2 {
        let i = 0;
        while i < m && i < PXF_MAX fuel 48 {
            let en = bufaddr(pxf_out) + 128 * i;
            let f = load64(en + 56);
            let c = f & 3;
            let ex = 0;
            if c == 3 || (c == 2 && (f & 16) == 0) {
                ex = 1;
            }
            if c != 1 && ex == 0 && pass == 1 && (f & 64) != 0 && pxf_mv == 1 {
                // an additive cell keyed by an address: that holder's
                // account word (a contract may read its own balance, and
                // a sender's is the header's: none here)
                if ((f >> 8) & 255) != wadd(pxf_cp, 1) && nk < PXS_EW {
                    store64(e + 8 * nk, imp_pxs_hash(en + 76, PXS_A));
                    nk = nk + 1;
                }
            } else if c != 1 && ex == 1 - pass && nk < PXS_EW {
                let v = wadd(imp_pxf_h20(en + 32), wmul(f >> 32, PXF_KW));
                v = wadd(v, wmul(imp_pxf_h32(en + 64), PXF_K0));
                v = wadd(v, wmul(imp_pxf_h32(en + 96), PXF_K1));
                let c0 = 0;
                let c1 = 0;
                if pxf_cp != PXS_NONE && ((f >> 8) & 255) == wadd(pxf_cp, 1) {
                    c0 = 1;
                }
                if pxf_cp != PXS_NONE && ((f >> 16) & 255) == wadd(pxf_cp, 1) {
                    c1 = 1;
                }
                if c0 + c1 == 0 {
                    store64(e + 8 * nk, imp_pxf_fin(v, ex));
                } else {
                    store64(e + 8 * nk, ((v & PXF_M59) << 5) | (c1 << 4) | (c0 << 3) | (ex << 2) | PXF_C);
                }
                nk = nk + 1;
            }
            i = i + 1;
        }
        pass = pass + 1;
    }
    return nk | pxf_rf;
}

// Phase 1 (imp_pxs_call): from T8 unless TL_PX_FP (mode) is 0,
// imp_pxf_call's keys of the TIP-20 call; PXS_NONE otherwise.
@total @span(c20, 20, inp, n, e, 32) fn imp_pxf_gen(mode: u64, c20: u64, inp: u64, n: u64, e: u64, nk: u64) -> u64 {
    if mode == 0 || imp_pxs_t8() != 1 {
        return PXS_NONE;
    }
    return imp_pxf_call(c20, inp, n, e, nk);
}

// Worker 0 (imp_px_sched, pass 1): side-table word x, a PXF_C word
// resolved for the sender at snd.
@total @span(snd, 20) fn imp_pxf_word(x: u64, snd: u64) -> u64 {
    if (x & 3) == PXF_C {
        return imp_pxf_res(x, snd);
    }
    return x;
}

// For admission and prefetch: the storage footprint of the call inp[0..n]
// by sender snd (20 bytes) to the TIP-20 at c20 (20 bytes), when it runs a
// spec-defined op (imp_pxf_dec's): its entries, exact slots included, at
// out (128 bytes each, at most PXF_MAX; gen0's layout, docs/HILLCLIMB.md
// "Implemented: footprint"), the count; PXS_NONE otherwise. The keys are
// the op's (the balances, allowance, supply and cap it may touch), not the
// call's prelude (the token's paused, policy and reward words), and they
// hold at every fork (before T8 the rewards step reads more).
@total @span(c20, 20, snd, 20, inp, n, out, 6144) fn imp_fp_call(c20: u64, snd: u64, inp: u64, n: u64, out: u64) -> u64 {
    if imp_is_tip20(c20) == 0 || imp_pxf_dec(inp, n) == 0 {
        return PXS_NONE;
    }
    if pxf_cp == 0 {
        // every caller imp_pxf_dec names is the op's first parameter
        w_from_be(bufaddr(pxf_a), snd, 0, 20);
    }
    let m = imp_pxf_fp(c20, 1);
    if m > PXF_MAX {
        return PXS_NONE;
    }
    mem_copy(out, bufaddr(pxf_out), 128 * m);
    return m;
}

const PXS_ARRSZ = 134217728;     // 8 * PXS_TXW * 1048576
const PXS_HTSZ = 33554432;       // 32 * PXS_HCAP
@halts("unreviewed") @span(return, PXS_ARRSZ) fn pxs_arrm() -> u64 {
    if pxs_arr == 0 { exit(95); }
    return pxs_arr;
}
@halts("unreviewed") @span(return, PXS_HTSZ) fn pxs_htm() -> u64 {
    if pxs_ht == 0 { exit(95); }
    return pxs_ht;
}
// Word j of slice transaction x's entry.
@halts("unreviewed") fn pxs_w(x: u64, j: u64) -> u64 {
    let a = pxs_arrm();
    if x >= 1048576 || j >= PXS_TXW { exit(95); }
    return load64(a + 8 * (PXS_TXW * x + j));
}
@halts("unreviewed") fn pxs_ws(x: u64, j: u64, v: u64) -> u64 {
    let a = pxs_arrm();
    if x >= 1048576 || j >= PXS_TXW { exit(95); }
    store64(a + 8 * (PXS_TXW * x + j), v);
    return 0;
}
@total fn imp_pxs_find(x: u64) -> u64 {
    let it = 0;
    while pxs_w(x, 12) != x && it < 1048576 fuel 1048576 {
        let p = pxs_w(x, 12);
        let pp2 = pxs_w(p, 12);
        pxs_ws(x, 12, pp2);
        x = pp2;
        it = it + 1;
    }
    return x;
}

// Joins the groups of slice transactions x and y unless the group would
// pass cap transactions.
@total fn imp_pxs_union(x: u64, y: u64, cap: u64) -> u64 {
    let rx = imp_pxs_find(x);
    let ry = imp_pxs_find(y);
    if rx == ry {
        return 0;
    }
    let sx = pxs_w(rx, 13);
    let sy = pxs_w(ry, 13);
    if wadd(sx, sy) > cap {
        pxs_nref = wadd(pxs_nref, 1);
        return 0;
    }
    if sx < sy {
        let t = rx;
        rx = ry;
        ry = t;
    }
    pxs_ws(ry, 12, rx);
    pxs_ws(rx, 13, wadd(sx, sy));
    if pxs_w(rx, 14) == 0 {
        pxs_ws(rx, 14, pxs_w(ry, 14));
    }
    return 0;
}

// Prefetches the table entries of the slice transaction at byte o of a (m
// bytes): its keys' (imp_px_sched, f 0), or (f 1, passes 2 and 3) those at
// the slots pass 1 found, a slot word of 0 a key without one.
@total @span(a, m) fn imp_pxs_pf(a: u64, o: u64, m: u64, f: u64) -> u64 {
    let j = 0;
    while j < 6 && o <= m && m - o >= 56 fuel 6 {
        let key = load64(a + o) & 18446744073709551612;
        let s1 = load64(a + o + 48);
        if f == 0 {
            prefetch(wadd(pxs_ht, 32 * ((key ^ (key >> 32)) & (PXS_HCAP - 1))));
        } else if s1 != 0 {
            prefetch(wadd(pxs_ht, wmul(32, s1 - 1)));
        }
        o = o + 8;
        j = j + 1;
    }
    return 0;
}

// The table slot of key word k (flags stripped), inserted when new;
// PXS_NONE when the table is half full.
@total fn imp_pxs_slot(k: u64) -> u64 {
    let key = k & 18446744073709551612;
    let m = PXS_HCAP - 1;
    let h = (key ^ (key >> 32)) & m;
    let tb = pxs_htm();
    let n = 0;
    while n < PXS_HCAP fuel 1048576 {
        let e = tb + 32 * h;
        let w = load64(e);
        if w == key {
            return h;
        }
        if w == 0 {
            if pxs_used >= PXS_HCAP / 2 {
                return PXS_NONE;
            }
            store64(e, key);
            store64(e + 8, 0);
            store64(e + 16, 0);
            store64(e + 24, 0);
            pxs_used = wadd(pxs_used, 1);
            return h;
        }
        h = (h + 1) & m;
        n = n + 1;
    }
    return PXS_NONE;
}

// The least loaded worker for a group of s (round robin among those under
// the even share, worker 0 under pxs_cut percent less).
@total fn imp_pxs_least(nw: u64, tot: u64, s: u64) -> u64 {
    if nw == 0 || nw > 64 {
        return 0;
    }
    let target = wadd(wadd(tot, s) / nw, 1);
    let j = 0;
    while j < nw fuel 64 {
        let w_1 = wadd(pxs_rr, j) % nw;
        if pxs_ld[w_1] < target && (w_1 != 0 || pxs_cut == 0 || pxs_ld[0] < wmul(target / 100, wsub(100, pxs_cut))) {
            pxs_rr = w_1 + 1;
            return w_1;
        }
        j = j + 1;
    }
    let b = 0;
    let w_2 = 1;
    while w_2 < nw fuel 64 {
        if b < 64 && (pxs_ld[w_2] < pxs_ld[b] || (b == 0 && pxs_cut != 0)) {
            b = w_2;
        }
        w_2 = w_2 + 1;
    }
    return b;
}

// Worker 0 (exec/par_ahead.tl pax_sslice): owners for the n window
// transactions from g0 (headers at hdr0, keys at sk), nw workers, groups of
// at most capp percent of the fair share; the counters to tab's words
// from 1120. Mode 2 (TL_PX_SCHED=2) groups as 1 does, then spreads every
// group over the workers.
@halts("unreviewed") @span(hdr0, 75497472, sk, 33554432, tab, 1160) fn imp_px_sched(hdr0: u64, sk: u64, g0: u64, n: u64, nw: u64, capp: u64, gen: u64, tab: u64, mode: u64) -> u64 {
    if nw < 2 || nw > 64 || n == 0 || g0 >= 1048576 || n > 1048576 - g0 {
        return 0;
    }
    if pxs_ht == 0 {
        pxs_ht = nd_mmap(PXS_HTSZ);
        pxs_arr = nd_mmap(PXS_ARRSZ);
        nd_pool_note(pxs_arr, PXS_ARRSZ, ND_P_PXS_ARR);
    }
    let tb = pxs_htm();
    let a = pxs_arrm();
    if wadd(pxs_used, 4 * n + 16) > PXS_HCAP / 2 {
        let z_1 = 0;
        while z_1 < 4194304 fuel 4194304 {
            store64(tb + 8 * z_1, 0);
            z_1 = z_1 + 1;
        }
        pxs_used = 0;
    }
    let ss = (pxs_ss % 4294967295) + 1;
    pxs_ss = ss;
    let wn = (gen % 4294967295) + 1;
    if capp > 100000 {
        capp = 100000;
    }
    let cap = wmul(n, capp) / (100 * nw);
    if cap < 64 {
        cap = 64;
    }
    // Keys: the sender's nonce (a 2D nonce's only as a read: it joins
    // the sender's other transactions up to their last nonce use, as its
    // record reads the sender's account), the sender's balance and the
    // predicted keys. The expiring ring's pointer is guessed per worker
    // (exec/par_ahead.tl pax_xguess), so ring transactions stay with
    // their senders rather than in one group.
    let i = 0;
    // pass 1: keys, each key's last exact use in the slice
    while i < n fuel 1048576 {
        let gi_1 = g0 + i;
        if gi_1 >= 1048576 {
            return 0;
        }
        let h_1 = hdr0 + PX_HDR * gi_1;
        let kb_1 = a + 8 * PXS_TXW * i;
        let z_2 = 0;
        while z_2 < 6 fuel 6 {
            store64(kb_1 + 8 * z_2, 0);
            z_2 = z_2 + 1;
        }
        if load64(h_1 + 24) != 0 {
            let e = sk + 8 * PXS_EW * gi_1;
            let fl = load64(e);
            // the sender's nonce (a 2D one only reads it) and balance
            let nf = PXS_E;
            if (fl & 1) == 1 && (fl & PXS_NOSND) != 0 {
                nf = PXS_A;
            }
            store64(kb_1, imp_pxs_hash(h_1 + 32, nf) ^ PXS_NK);
            if (fl & 1) == 0 || (fl & PXS_SBX) != 0 {
                store64(kb_1 + 8, imp_pxs_hash(h_1 + 32, PXS_E));
            } else {
                store64(kb_1 + 8, imp_pxs_hash(h_1 + 32, PXS_A));
            }
            let j = 2;
            if (fl & 1) == 1 {
                let q = 1;
                while q < PXS_EW && j < 6 fuel 4 {
                    let x_1 = imp_pxf_word(load64(e + 8 * q), h_1 + 32);
                    if x_1 != 0 {
                        store64(kb_1 + 8 * j, x_1);
                        j = j + 1;
                    }
                    q = q + 1;
                }
            }
        }
        i = i + 1;
    }
    // then each key's table entry, the entries 8 transactions ahead fetched
    i = 0;
    while i < n fuel 1048576 {
        let gi_2 = g0 + i;
        if gi_2 >= 1048576 {
            return 0;
        }
        let h_2 = hdr0 + PX_HDR * gi_2;
        let kb_2 = a + 8 * PXS_TXW * i;
        imp_pxs_pf(a, 8 * PXS_TXW * (i + 8), 8 * PXS_TXW * n, 0);
        if load64(h_2 + 24) != 0 {
            let jj_1 = 0;
            while jj_1 < 6 fuel 6 {
                let x_2 = load64(kb_2 + 8 * jj_1);
                store64(kb_2 + 48 + 8 * jj_1, 0);
                if x_2 != 0 {
                    let s_1 = imp_pxs_slot(x_2);
                    if s_1 >= PXS_HCAP {
                        store64(kb_2 + 8 * jj_1, 0);
                    } else {
                        store64(kb_2 + 48 + 8 * jj_1, s_1 + 1);
                        let en_1 = tb + 32 * s_1;
                        let w2 = load64(en_1 + 16);
                        if (w2 >> 32) != ss {
                            store64(en_1 + 16, (ss << 32) | (w2 & 4294967295));
                            store64(en_1 + 24, 0);
                        }
                        if (x_2 & PXS_E) != 0 {
                            store64(en_1 + 24, (load64(en_1 + 24) & 18446744069414584320) | (i + 1));
                        }
                    }
                }
                jj_1 = jj_1 + 1;
            }
        }
        i = i + 1;
    }
    // pass 2: groups, and the pins earlier slices of the window left
    i = 0;
    while i < n fuel 1048576 {
        let gi_3 = g0 + i;
        if gi_3 >= 1048576 {
            return 0;
        }
        let h_3 = hdr0 + PX_HDR * gi_3;
        let kb_3 = a + 8 * PXS_TXW * i;
        imp_pxs_pf(a, 8 * PXS_TXW * (i + 8), 8 * PXS_TXW * n, 1);
        if load64(h_3 + 24) == 0 {
            store64(kb_3 + 96, PXS_NONE);
        } else {
            store64(kb_3 + 96, i);
            store64(kb_3 + 104, 1);
            store64(kb_3 + 112, 0);
            store64(kb_3 + 120, 0);
            let jj_2 = 0;
            while jj_2 < 6 fuel 6 {
                let x_3 = load64(kb_3 + 8 * jj_2);
                let s1_1 = load64(kb_3 + 48 + 8 * jj_2);
                if x_3 != 0 && s1_1 != 0 && s1_1 <= PXS_HCAP {
                    let en_2 = tb + 32 * (s1_1 - 1);
                    let w3 = load64(en_2 + 24);
                    let le = w3 & 4294967295;
                    let fe = x_3 & PXS_E;
                    if fe != 0 || i + 1 <= le {
                        let rep = w3 >> 32;
                        if rep == 0 {
                            store64(en_2 + 24, ((i + 1) << 32) | le);
                        } else {
                            imp_pxs_union(i, rep - 1, cap);
                        }
                    }
                    let w1 = load64(en_2 + 8);
                    let pv1 = w1 & 4294967295;
                    let sw = load64(en_2 + 16) & 4294967295;
                    let known = 0;
                    if sw != 0 && (sw == wn || sw + 1 == wn) {
                        known = 1;
                    }
                    if pv1 != 0 && (w1 >> 32) == wn && (fe != 0 || known == 1) {
                        let r_1 = imp_pxs_find(i);
                        if pxs_w(r_1, 14) == 0 {
                            pxs_ws(r_1, 14, pv1);
                        }
                    }
                }
                jj_2 = jj_2 + 1;
            }
        }
        i = i + 1;
    }
    // pass 3: each group to a worker, in order of first transaction
    let w = 0;
    while w < nw fuel 64 {
        pxs_ld[w] = 0;
        w = w + 1;
    }
    let tot = 0;
    let act = 0;
    i = 0;
    while i < n fuel 1048576 {
        let gi_4 = g0 + i;
        if gi_4 >= 1048576 {
            return 0;
        }
        let h_4 = hdr0 + PX_HDR * gi_4;
        let kb_4 = a + 8 * PXS_TXW * i;
        imp_pxs_pf(a, 8 * PXS_TXW * (i + 8), 8 * PXS_TXW * n, 1);
        if load64(kb_4 + 96) != PXS_NONE {
            let r_2 = imp_pxs_find(i);
            let wk = pxs_w(r_2, 15);
            if wk == 0 {
                let p = pxs_w(r_2, 14);
                let s_2 = pxs_w(r_2, 13);
                if p != 0 && p <= nw && wadd(pxs_ld[p - 1], s_2) <= cap {
                    wk = p;
                    pxs_npin = wadd(pxs_npin, 1);
                } else {
                    wk = wadd(imp_pxs_least(nw, tot, s_2), 1);
                }
                if wk == 0 || wk > 64 {
                    exit(95);
                }
                pxs_ws(r_2, 15, wk);
                pxs_ld[wk - 1] = wadd(pxs_ld[wk - 1], s_2);
                tot = wadd(tot, s_2);
                if s_2 >= 2 {
                    pxs_ngrp = wadd(pxs_ngrp, 1);
                }
                if s_2 > pxs_nmax {
                    pxs_nmax = s_2;
                }
            }
            if mode == 2 {
                // TL_PX_SCHED=2 (tests): every group spread round robin,
                // the worst placement there is; roots must not change
                store64(h_4 + 24, gi_4 % nw + 1);
            } else {
                store64(h_4 + 24, wk);
            }
            act = wadd(act, 1);
            let jj_3 = 0;
            while jj_3 < 6 fuel 6 {
                let x_4 = load64(kb_4 + 8 * jj_3);
                let s1_2 = load64(kb_4 + 48 + 8 * jj_3);
                if x_4 != 0 && s1_2 != 0 && s1_2 <= PXS_HCAP {
                    let en_3 = tb + 32 * (s1_2 - 1);
                    if (x_4 & PXS_E) != 0 {
                        store64(en_3 + 8, (wn << 32) | wk);
                        store64(en_3 + 16, (load64(en_3 + 16) & 18446744069414584320) | wn);
                    } else if (load64(en_3 + 8) >> 32) != wn {
                        store64(en_3 + 8, (wn << 32) | wk);
                    }
                }
                jj_3 = jj_3 + 1;
            }
        }
        i = i + 1;
    }
    pxs_ntx = wadd(pxs_ntx, act);
    if (imp_pxs_sx() & 1) != 0 {
        imp_pxs_dump(sk, g0, n, nw);
    }
    store64(tab + 1120, pxs_ntx);
    store64(tab + 1128, pxs_ngrp);
    store64(tab + 1136, pxs_nmax);
    store64(tab + 1144, pxs_npin);
    store64(tab + 1152, pxs_nref);
    return 0;
}

// TL_PX_SDUMP & 1: the slice's groups to stderr, "PXG n <n> big <size>
// <exp> <mint> <burn> w <most any worker got> s <sizes of groups of 2 or
// more>" (the largest group's transactions on an expiring nonce, mints,
// burns).
@total @span(sk, 33554432) fn imp_pxs_dump(sk: u64, g0: u64, n: u64, nw: u64) -> u64 {
    if n > 1048576 || g0 >= 1048576 || pxs_arr == 0 {
        return 0;
    }
    let big = PXS_NONE;
    let bs = 0;
    let i = 0;
    while i < n fuel 1048576 {
        if pxs_w(i, 12) == i && pxs_w(i, 13) > bs && imp_pxs_live(i) == 1 {
            bs = pxs_w(i, 13);
            big = i;
        }
        i = i + 1;
    }
    let ne = 0;
    let nm = 0;
    let nb = 0;
    i = 0;
    while i < n && big != PXS_NONE fuel 1048576 {
        let gi = g0 + i;
        if imp_pxs_live(i) == 1 && imp_pxs_find(i) == big && gi < 1048576 {
            let fl = load64(sk + 8 * PXS_EW * gi);
            if (fl & PXS_EXP) != 0 {
                ne = wadd(ne, 1);
            }
            if (fl & PXS_FMINT) != 0 {
                nm = wadd(nm, 1);
            }
            if (fl & PXS_FBURN) != 0 {
                nb = wadd(nb, 1);
            }
        }
        i = i + 1;
    }
    imp_pxs_oc(80); imp_pxs_oc(88); imp_pxs_oc(71); imp_pxs_oc(32); imp_pxs_oc(110); imp_pxs_oc(32);
    imp_pxs_onum(n);
    imp_pxs_oc(32); imp_pxs_oc(98); imp_pxs_oc(32);
    imp_pxs_onum(bs); imp_pxs_oc(32);
    imp_pxs_onum(ne); imp_pxs_oc(32);
    imp_pxs_onum(nm); imp_pxs_oc(32);
    imp_pxs_onum(nb); imp_pxs_oc(32); imp_pxs_oc(119); imp_pxs_oc(32);
    let ml = 0;
    let w = 0;
    while w < nw && w < 64 fuel 64 {
        if pxs_ld[w] > ml {
            ml = pxs_ld[w];
        }
        w = w + 1;
    }
    imp_pxs_onum(ml); imp_pxs_oc(32); imp_pxs_oc(115);
    i = 0;
    while i < n fuel 1048576 {
        if imp_pxs_live(i) == 1 && imp_pxs_find(i) == i && pxs_w(i, 13) >= 2 {
            imp_pxs_oc(32);
            imp_pxs_onum(pxs_w(i, 13));
        }
        i = i + 1;
    }
    imp_pxs_oc(10);
    return imp_pxs_oflush();
}
// 1 when slice transaction x took part in the grouping (pass 2 set its
// word 12 from PXS_NONE).
@total fn imp_pxs_live(x: u64) -> u64 {
    if pxs_w(x, 12) != PXS_NONE {
        return 1;
    }
    return 0;
}

// TL_PX_SDUMP & 2: a refused record's predicted flags and its sender's
// first 8 bytes, "PXT <flags> <sender word>" (stdout, after the PXI line
// TL_PAR_CANARY=2 prints for the read that sent it back).
var pxs_wb: u64;
@halts("unreviewed") @span(return, 64) fn pxs_wbm() -> u64 {
    if pxs_wb == 0 { exit(95); }
    return pxs_wb;
}
// pxs_wb, mapped on first use (at startup by node/val_glue.tl nd_warm).
@total fn pxs_wb_map() -> u64 {
    if pxs_wb == 0 {
        pxs_wb = nd_mmap(64);
    }
    return 0;
}
@total @span(snd, 8) fn imp_pxs_why(t: u64, snd: u64) -> u64 {
    pxs_wb_map();
    let b = pxs_wbm();
    imp_px_keys(t, b);
    put(80); put(88); put(84); put(32);
    put_num(load64(b));
    put(32);
    put_num(load64(snd));
    put(10);
    return 0;
}

// The summary's TL_PX_SCHED counters (worker 0's, in tab's words from 1120).
@total @span(tab, 1160) fn imp_px_sched_put(tab: u64) -> u64 {
    let s = bufaddr(pxs_lbl);
    imp_px_put(s, 12);
    put_num(load64(tab + 1120));
    imp_px_put(s + 12, 11);
    put_num(load64(tab + 1128));
    imp_px_put(s + 23, 11);
    put_num(load64(tab + 1136));
    imp_px_put(s + 34, 11);
    put_num(load64(tab + 1144));
    imp_px_put(s + 45, 11);
    put_num(load64(tab + 1152));
    return 0;
}

// The decimal value of environment entry key (klen bytes with its '=') in
// e[0..n), or def.
@total @span(e, n, key, klen) fn imp_px_getenv(e: u64, n: u64, key: u64, klen: u64, def: u64) -> u64 {
    if n > IMP_ENVCAP || klen > 64 {
        return def;
    }
    let i = 0;
    let it = 0;
    while i < n && it < IMP_ENVCAP fuel 1048576 {
        let j = 0;
        while j < klen fuel 64 {
            let q_1 = i + j;
            if q_1 >= n {
                break;
            }
            if load8(e + q_1) != load8(key + j) {
                break;
            }
            j = j + 1;
        }
        if j == klen {
            let v = 0;
            let q_2 = i + j;
            let c = 0;
            while q_2 < n && c < 20 fuel 20 {
                let d = load8(e + q_2);
                if d < '0' || d > '9' {
                    break;
                }
                v = wadd(wmul(v, 10), d - '0');
                q_2 = q_2 + 1;
                c = c + 1;
            }
            return v;
        }
        while i < n fuel 1048576 {
            if load8(e + i) == 0 {
                break;
            }
            i = i + 1;
        }
        i = i + 1;
        it = it + 1;
    }
    return def;
}

// The decimal value of environment variable key (klen bytes with its
// '='), or def; the environment is read once per process.
const IMP_ENVCAP = 1048576;   // /proc/self/environ bytes read
var imp_envb: u64;
var imp_envn: u64;
@halts("unreviewed") @span(return, IMP_ENVCAP) fn imp_envm() -> u64 {
    if imp_envb == 0 { exit(95); }
    return imp_envb;
}
@trusted("open(2), read(2) and close(2) of /proc/self/environ (the NUL-terminated path imp_px_env) into the IMP_ENVCAP-byte span b: its length, at most IMP_ENVCAP") @span(b, IMP_ENVCAP) fn imp_env_read(b: u64) -> u64 {
    let n = 0;
    let fd = syscall6(2, bufaddr(imp_px_env), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 0 {
        while n < IMP_ENVCAP fuel 1024 {
            let r = syscall6(0, fd, b + n, IMP_ENVCAP - n, 0, 0, 0);
            if slt(r, 1) == 1 {
                break;
            }
            n = n + r;
        }
        syscall6(3, fd, 0, 0, 0, 0, 0);
    }
    return n;
}
@total @span(key, klen) fn imp_env(key: u64, klen: u64, def: u64) -> u64 {
    if imp_envb == 0 {
        imp_envb = nd_mmap(IMP_ENVCAP);
        imp_envn = imp_env_read(imp_envm());
    }
    let n = imp_envn;
    if n > IMP_ENVCAP {
        n = IMP_ENVCAP;
    }
    return imp_px_getenv(imp_envm(), n, key, klen, def);
}

// The sender loop's queued recoveries (imp_execute1): tx imp_sq_k[i] at
// queue position imp_sq_p[i]. Recovers them (crypto/hooks.tl srq_flush);
// 0, or ImpErr.Sender for the first that failed (imp_bad_tx).
var imp_sq_k: [u64; 256];
var imp_sq_p: [u64; 256];
@capacity(256, drop) var imp_sqn: u64;

@total fn imp_sq_resolve() -> u64 {
    if imp_sqn == 0 {
        return 0;
    }
    srq_flush();
    let e = 0;
    let i = 0;
    while i < imp_sqn fuel 256 {
        if e == 0 && srq_rc[imp_sq_p[i]] != IfRes.Ok {
            imp_bad_tx = imp_sq_k[i];
            e = ImpErr.Sender;
        }
        i = i + 1;
    }
    imp_sqn = 0;
    return e;
}

// imp_px_child_aff's queued recoveries (imp_sq_k, imp_sq_p): recovered,
// then each tx's header as the worker writes it for one recovered at
// once, its "sender known" byte last; the batch's time is shared out.
@total fn imp_px_sq_resolve() -> u64 {
    let nq = imp_sqn;
    if nq == 0 {
        return 0;
    }
    let c0 = imp_px_us();
    srq_flush();
    let dt = wsub(imp_px_us(), c0) / nq;
    let i = 0;
    while i < nq && i < 256 fuel 256 {
        let k = imp_sq_k[i];
        let h = ipx_h(k);
        if srq_rc[imp_sq_p[i]] != IfRes.Ok {
            imp_px_pub(h, 3);
        } else {
            mem_copy(h + 32, ipx_snd(k), 20);
            store64(h + 24, 1);
        }
        store64(h + 56, wadd(load64(h + 56), dt));
        store8(h + 52, 1);
        i = i + 1;
    }
    imp_sqn = 0;
    return 0;
}

// TL_SIGBATCH=<n> (default 16, at most 256; 0 or 1 off): how many
// secp256k1 senders a recovery worker, a sender loop or a replay worker
// recovers at once (crypto/hooks.tl srq_*, ec_recover_batch).
const IMP_SIGB_DEF = 16;
var imp_sigb_k: [u8; 16] = "TL_SIGBATCH=";
var imp_sigb: u64;          // the value + 1 once read

@total fn imp_sigbatch() -> u64 {
    if imp_sigb != 0 {
        return imp_sigb - 1;
    }
    let v = imp_env(bufaddr(imp_sigb_k), 12, IMP_SIGB_DEF);
    if v > 256 {
        v = 256;
    }
    if v == 1 {
        v = 0;
    }
    imp_sigb = v + 1;
    return v;
}

fn imp_px_init() -> u64 {
    if imp_px_need != 0 {
        return 0;
    }
    // TL_PAR from the environment, or the validator's default (val_glue
    // vg_par_default): that default runs verified blocks on the workers
    // only, and builds sequentially (TL_PAR_BUILD default 0 then). A
    // parallel build forks its worker tree per block from the forked
    // builder, a fixed cost the time-fitted selection cap (propose.tl
    // pr_xns) charges per transaction, so each smaller block fitted a
    // smaller cap: 4 validators on 24 cores proposed 2,900 txs a block
    // where sequential builds proposed 9,300 (bj-tl-30k: 7,404 landed tx/s
    // against main's 13,942).
    let w = imp_env(bufaddr(imp_px_k1), 7, 1099511627776);
    let bd = 1;
    if w == 1099511627776 {
        w = imp_px_dflt;
        bd = 0;
    }
    imp_px_min = imp_env(bufaddr(imp_px_k2), 11, 128);
    imp_px_xptr = imp_env(bufaddr(imp_px_kx), 12, 1);
    imp_px_aff = imp_env(bufaddr(imp_px_k4), 11, 1);
    imp_px_hotp = imp_env(bufaddr(imp_px_kh), 11, 50);
    imp_px_bld = imp_env(bufaddr(imp_px_k5), 13, bd);
    imp_px_shd = imp_env(bufaddr(imp_px_k6), 13, 1);
    imp_px_tim = imp_env(bufaddr(imp_px_k7), 12, 0);
    imp_px_nofk = imp_env(bufaddr(imp_px_k8), 14, 0);
    imp_px_trust = imp_env(bufaddr(imp_px_k9), 13, 1);
    if imp_px_trust == 2 || imp_px_trust == 3 {
        imp_px_trust = 1;        // the test builds' canaries (tests/canary.tl tcy_trust)
    }
    imp_px_nowk = imp_env(bufaddr(imp_px_k10), 14, 0);
    imp_px_vpx = imp_env(bufaddr(imp_px_k12), 7, 1);
    // warm builds: on by default in the validator whenever it has workers
    // (TL_WARM_BUILD=0 turns them off)
    let wd = imp_wm_dflt;
    if w == 0 {
        wd = 0;
    }
    imp_wm = imp_env(bufaddr(imp_wm_k), 14, wd);
    exec_par_hints(imp_env(bufaddr(imp_px_k14), 11, 1));
    imp_rq_dis = imp_env(bufaddr(imp_rq_k), 9, 1);
    if imp_px_tim < 3 {
        exec_par_time(imp_px_tim);
    }
    imp_st_on = imp_env(bufaddr(imp_st_k), 10, 0);
    cr_init(imp_env(bufaddr(cr_k), 8, 0));
    ta_hold = imp_env(bufaddr(cr_hk), 11, 0);
    imp_rc = imp_env(bufaddr(imp_rc_k), 6, 2);
    imp_wb_tx = imp_env(bufaddr(imp_wb_k1), 8, 0);
    if w > PX_MAXW {
        w = PX_MAXW;
    }
    imp_px_need = nd_alloc(IMP_MAX_TX);
    imp_px_gid = nd_alloc(PX_W8SZ);
    imp_px_wk = nd_alloc(PX_W8SZ);
    if w == 0 {
        return 0;
    }
    // MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, read and write
    imp_px_mem = nd_mmap_shared(PX_MEMSZ);   // huge pages: node/hex.tl ND_HUGE
    nd_pool_note(imp_px_mem, PX_MEMSZ, ND_P_IMP_PX_MEM);
    imp_px_w = w;
    // private: zero in the committer, so each worker forks a clear table
    imp_px_ht = nd_mmap(PX_HTSZ);
    imp_px_hc = nd_mmap(PX_HCSZ);
    if imp_px_shd != 0 {
        imp_px_kmem = nd_mmap_shared(PX_KMSZ);
        nd_pool_note(imp_px_kmem, PX_KMSZ, ND_P_IMP_PX_KMEM);
    }
    return 0;
}

// The lane tag of tx t: PX_TEXP for an expiring nonce key, a mix of a
// 2D nonce key's bytes (never 0 or PX_TEXP), else 0.
@total fn imp_px_ltag(t: u64) -> u64 {
    if TxType(pool_o(t)) != TxType.Tempo {
        return 0;
    }
    let f = fld(pool_v(t), 6);
    let l = pool_l(f);
    if l == 0 || l > 32 {
        return 0;
    }
    let o = pool_span(f, l);
    let x = 0;
    let ones = 1;
    let i = 0;
    while i < l fuel 32 {
        let c = load8(o + i);
        if c != 255 {
            ones = 0;
        }
        x = wmul(x ^ c, 1099511628211);
        i = i + 1;
    }
    if ones == 1 && l == 32 {
        return PX_TEXP;
    }
    return x | 2;
}

// Facts about tx t a TL_PARX worker leaves in the header of the
// record it ran (exec/par_ahead.tl, its byte 52), which the
// committer takes instead of decoding a transaction kept as its bytes
// (imp_px_exec, imp_execute1): with all 0 bit 0 a system tx, bit 1
// (TL_PAR_XPTR) tagged PX_TEXP (the worker guessed its ring pointer); with
// all 1 bit 2 a payment at the block's fork, bit 3 a 0x76 on a subblock
// nonce key, and bit 4.
var imp_px_mt: u64;          // the committer: the running tx's facts from its worker (0: none)
fn imp_px_meta(t: u64, all: u64) -> u64 {
    if all == 0 {
        let r_1 = imp_is_system(t);
        if imp_px_xptr == 1 && imp_px_ltag(t) == PX_TEXP {
            r_1 = r_1 | 2;
        }
        return r_1;
    }
    if dec_txl(t) != 0 {
        return 16;               // kept as its bytes, not decoding: it fails where it runs
    }
    let r_2 = 16;
    if imp_is_payment(t, hf_load(imp_env_m() + BE_HARDFORK)) != 0 {
        r_2 = r_2 | 4;
    }
    if tx_sbn(t) != 0 {
        r_2 = r_2 | 8;
    }
    return r_2;
}

// 1 when the block's expiring lane holds more than TL_PAR_HOT percent of
// its (non-system) txs: one chain, so the block runs serially, never
// handed to the workers (node/fpx.tl, node/vpx.tl) and with its senders
// recovered in batches as without TL_PAR. Needs no sender. 2 when the
// block holds only system txs: serial too, but no reason to stop the
// workers.
@total fn imp_px_hot(txs: u64, n: u64) -> u64 {
    if imp_px_hotp == 0 || n > IMP_MAX_TX {
        return 0;
    }
    let t0 = pool_v(txs);
    let ne = 0;
    let nx = 0;
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        let t = wadd(t0, k);
        if imp_is_system(t) == 0 {
            ne = wadd(ne, 1);
            if imp_px_ltag(t) == PX_TEXP {
                nx = wadd(nx, 1);
            }
        }
        k = k + 1;
    }
    if (imp_px_xptr == 0 || imp_px_xone == 1) && nx > 1 && wmul(nx, 100) > wmul(ne, imp_px_hotp) {
        return 1;
    }
    if ne == 0 && n > 0 {
        return 2;                // system txs only: serial, workers kept
    }
    return 0;
}

// After a block (committer): with TL_PAR_XPTR, whether its expiring
// lane, if past TL_PAR_HOT percent, was mostly one sender's (its first
// expiring tx's): one lane then, so the next such block runs serially at
// once (imp_px_hot) instead of waiting for its senders to find that out.
// Not under TL_PARX (imp_pa_on), which never asks imp_px_hot.
@total fn imp_px_xnote(txs: u64, n: u64) -> u64 {
    if imp_px_w == 0 || imp_px_xptr == 0 || imp_px_hotp == 0 || n > IMP_MAX_TX || imp_pa_on == 1 {
        return 0;                // no workers: imp_px_hot never runs (fpx, vpx, imp_execute1)
    }
    let t0 = pool_v(txs);
    let ne = 0;
    let nx = 0;
    let ns = 0;
    let f = IMP_MAX_TX;
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        let t = wadd(t0, k);
        if imp_is_system(t) == 0 {
            ne = wadd(ne, 1);
            if imp_px_ltag(t) == PX_TEXP {
                nx = wadd(nx, 1);
                if f == IMP_MAX_TX {
                    f = k;
                }
                let o = ipx_snd(f);
                let s = ipx_snd(k);
                if load64(o) == load64(s) && load64(o + 8) == load64(s + 8) && load64(o + 12) == load64(s + 12) {
                    ns = wadd(ns, 1);
                }
            }
        }
        k = k + 1;
    }
    if nx > 1 && wmul(nx, 100) > wmul(ne, imp_px_hotp) {
        imp_px_xone = 0;
        if wmul(ns, 100) > wmul(nx, imp_px_hotp) {
            imp_px_xone = 1;
        }
    }
    return 0;
}

// 1 when txs j and k are of one lane. With TL_PAR_XPTR a sender's
// expiring nonce txs share its protocol nonce lane (tags 1 and 0): both
// read its account, so they run on one worker in order.
@total fn imp_px_leq(j: u64, k: u64) -> u64 {
    let g = ipx_tg_ld(k);
    let gj = ipx_tg_ld(j);
    if gj != g && (imp_px_xptr == 0 || (gj | g) != 1) {
        return 0;
    }
    if g == PX_TEXP && imp_px_xptr == 0 {
        return 1;
    }
    let o = ipx_snd(j);
    let s = ipx_snd(k);
    if load64(o) == load64(s) && load64(o + 8) == load64(s + 8) && load64(o + 12) == load64(s + 12) {
        return 1;
    }
    return 0;
}

// The first slot of tx k's lane in a PX_HTN table.
@total fn imp_px_lh(k: u64) -> u64 {
    let g = ipx_tg_ld(k);
    let x = g & (18446744073709551615 - imp_px_xptr);   // with TL_PAR_XPTR, PX_TEXP hashes as 0 (imp_px_leq)
    if g != PX_TEXP || imp_px_xptr == 1 {
        let s = ipx_snd(k);
        x = x ^ load64(s) ^ load64(s + 8) ^ load64(s + 12);
    }
    return wmul(x, 11400714819323198485) >> 47;
}

// Worker w, once every sender of the block is in: each tx's lane, the
// lanes' counts, and the txs of a lane past TL_PAR_HOT percent of the
// block marked to run on the committer (imp_px_hk), worker w publishing
// state 2 for its own (txs w, w + n, ...) at once.
@nondeterministic("a TL_PAR worker's lane marks: spins with sched_yield until the other workers publish each transaction's sender header in shared memory") @total fn imp_px_lanes(w: u64, txs: u64, n: u64) -> u64 {
    let nw = imp_px_w;
    if n > IMP_MAX_TX || nw == 0 {
        return 0;
    }
    let t0 = pool_v(txs);
    let nu = 0;
    let ne = 0;
    let k = 0;
    // The expiring lane needs no sender: when it is past the bound the
    // block is hot before any other worker's senders are in, so worker w
    // hands its own txs to the committer at once.
    let nx = 0;
    while k < n fuel IMP_MAX_TX {
        if ipx_sys(k) == 0 {
            ne = wadd(ne, 1);
            if imp_px_ltag(wadd(t0, k)) == PX_TEXP {
                nx = wadd(nx, 1);
            }
        }
        k = k + 1;
    }
    if imp_px_xptr == 0 && imp_px_hotp != 0 && nx > 1 && wmul(nx, 100) > wmul(ne, imp_px_hotp) {
        k = 0;
        while k < n fuel IMP_MAX_TX {
            ipx_hk_st(k, 0);
            if ipx_sys(k) == 0 {
                ipx_hk_st(k, 1);
                let h_1 = ipx_h(k);
                if k % nw == w && load64(h_1) == 0 {
                    imp_px_pub(h_1, 2);
                }
            }
            k = k + 1;
        }
        return 0;
    }
    ne = 0;
    k = 0;
    while k < n fuel IMP_MAX_TX {
        let h_2 = ipx_h(k);
        while load8(h_2 + 52) == 0 fuel 18446744073709551615 {
            syscall6(24, 0, 0, 0, 0, 0, 0);
        }
        ipx_hk_st(k, 0);
        ipx_tg_st(k, 0);
        if ipx_sys(k) == 0 && load64(h_2) != 3 {
            if ipx_need(k) == 1 {
                mem_copy(ipx_snd(k), h_2 + 32, 20);
            }
            ipx_tg_st(k, imp_px_ltag(wadd(t0, k)));
            ne = wadd(ne, 1);
            let i = imp_px_lh(k);
            let it = 0;
            while it < PX_HTN fuel PX_HTN {
                let e_1 = ipx_hc_ld(i);
                if e_1 == 0 {
                    ipx_hc_st(i, (k + 1) | 4294967296);
                    ipx_hu_st(nu, i);
                    nu = wadd(nu, 1);
                    break;
                }
                if imp_px_leq(wsub(e_1 & 4294967295, 1), k) == 1 {
                    ipx_hc_st(i, wadd(e_1, 4294967296));
                    break;
                }
                i = (i + 1) & (PX_HTN - 1);
                it = it + 1;
            }
        }
        k = k + 1;
    }
    if nu > IMP_MAX_TX {
        nu = IMP_MAX_TX;
    }
    // a lane past the bound: its first tx's mark, then each tx takes its
    // first tx's
    // A block with such a lane runs all of it on the committer: records
    // between the lane's txs would drop exec's caches at each one
    // (exec_par_sync), so the workers only recover its senders.
    let hot = 0;
    let j = 0;
    while j < nu && imp_px_hotp != 0 fuel IMP_MAX_TX {
        let e_2 = ipx_hc_ld(ipx_hu_ld(j));
        if wmul(e_2 >> 32, 100) > wmul(ne, imp_px_hotp) && (e_2 >> 32) > 1 {
            hot = 1;
        }
        j = j + 1;
    }
    k = 0;
    while k < n && hot == 1 fuel IMP_MAX_TX {
        let h_3 = ipx_h(k);
        if ipx_sys(k) == 0 && load64(h_3) != 3 {
            ipx_hk_st(k, 1);
            if k % nw == w && load64(h_3) == 0 {
                imp_px_pub(h_3, 2);
            }
        }
        k = k + 1;
    }
    j = 0;
    while j < nu fuel IMP_MAX_TX {
        ipx_hc_st(ipx_hu_ld(j), 0);
        j = j + 1;
    }
    return 0;
}

// The worker of tx k under sender affinity (txs 0..k-1 assigned before
// it, in order): the worker of the sender's first tx, else the one with
// the fewest txs so far (the lowest index among equals).
@halts("unreviewed") fn imp_px_assign(k: u64) -> u64 {
    if imp_px_gok == 1 {
        let g = ipx_gid_ld(k);
        let gw = 0;
        if g < k {
            gw = ipx_wk_ld(g);
        } else {
            let v = 1;
            while v < imp_px_w && v < PX_MAXW fuel PX_MAXW {
                if imp_px_cnt[v] < imp_px_cnt[gw] {
                    gw = v;
                }
                v = v + 1;
            }
        }
        if gw >= PX_MAXW {
            exit(95);
        }
        ipx_wk_st(k, gw);
        imp_px_cnt[gw] = wadd(imp_px_cnt[gw], 1);
        return gw;
    }
    if ipx_hk_ld(k) == 1 {
        return PX_MAXW;          // its lane runs on the committer
    }
    let i = imp_px_lh(k);
    let it = 0;
    while it < PX_HTN fuel PX_HTN {
        let e = ipx_ht_ld(i);
        if e == 0 {
            break;
        }
        if imp_px_leq(wsub(e & 4294967295, 1), k) == 1 {
            let w_1 = e >> 32;
            if w_1 >= PX_MAXW {
                exit(95);
            }
            imp_px_cnt[w_1] = wadd(imp_px_cnt[w_1], 1);
            return w_1;
        }
        i = (i + 1) & (PX_HTN - 1);
        it = it + 1;
    }
    let b = 0;
    let w_2 = 1;
    while w_2 < imp_px_w && w_2 < PX_MAXW fuel PX_MAXW {
        if imp_px_cnt[w_2] < imp_px_cnt[b] {
            b = w_2;
        }
        w_2 = w_2 + 1;
    }
    ipx_ht_st(i, wadd(k, 1) | (b << 32));
    imp_px_cnt[b] = wadd(imp_px_cnt[b], 1);
    return b;
}

// The expiring ring pointer prediction (TL_PAR_XPTR): a worker reads the
// Nonce precompile's slot 3 (node/handler.tl HD_RING_PTR) at block start;
// before the k-th non-system expiring-nonce tx of the block it stores
// ptr0 + k there, in its own node state and unrecorded, so the tx's
// recorded read of slot 3 is the guess. Those records take every read
// checked (imp_px_exec), so a wrong guess (a ring wrap, an earlier
// expiring tx rerun out of order) only sends the record back.
@total fn imp_px_xinit() -> u64 {
    let a = bufaddr(imp_px_xa);
    let q = 0;
    while q < 32 fuel 32 {
        store8(a + q, 0);
        store8(bufaddr(imp_px_xk) + q, 0);
        q = q + 1;
    }
    store8(a, 0x4e);
    store8(a + 1, 0x4f);
    store8(a + 2, 0x4e);
    store8(a + 3, 0x43);
    store8(a + 4, 0x45);
    store8(bufaddr(imp_px_xk) + 31, 3);
    return 0;
}

@total fn imp_px_xptr0() -> u64 {
    if imp_px_xptr == 0 {
        return 0;
    }
    imp_px_xinit();
    tp_if_sload(bufaddr(imp_px_xa), bufaddr(imp_px_xk), bufaddr(imp_px_xv));
    let v = 0;
    let i = 24;
    while i < 32 fuel 32 {
        v = (v << 8) | load8(bufaddr(imp_px_xv) + i);
        i = i + 1;
    }
    return v;
}

@total fn imp_px_xset(v: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = 0;
        if i >= 24 {
            b = (v >> (8 * (31 - i))) & 255;
        }
        store8(bufaddr(imp_px_xv) + i, b);
        i = i + 1;
    }
    return tp_if_sstore(bufaddr(imp_px_xa), bufaddr(imp_px_xk), bufaddr(imp_px_xv));
}

// Worker w under sender affinity: the senders due among txs w, w + n, ...,
// then, once every tx's sender is known (byte 52 of its header), its own
// txs in order, keeping their writes. Header word 64: w + 1, and 256 when
// the tx wrote to this worker's node state.
@nondeterministic("a forked TL_PAR worker's body: recovers senders and executes its share of the block into shared memory, spinning with sched_yield on the other workers' headers; the committer checks and merges the records in transaction order") @run(report) @halts("unreviewed") fn imp_px_child_aff(w: u64, txs: u64, n: u64, env: u64) -> u64 {
    let nw = imp_px_w;
    if n > IMP_MAX_TX || w >= PX_MAXW || nw == 0 || nw > PX_MAXW {
        exit(95);
    }
    let reg = ipx_reg(w);
    let t0 = pool_v(txs);
    // plain secp256k1 senders recovered TL_SIGBATCH at a time
    // (imp_px_sq_resolve), each one's header written once it is in
    let nb = imp_sigbatch();
    imp_sqn = 0;
    let k = w;
    let it = 0;
    while k < n && it < IMP_MAX_TX fuel IMP_MAX_TX {
        let h_1 = ipx_h(k);
        let qd = 0;
        if ipx_sys(k) == 0 && ipx_need(k) == 1 {
            let c0 = imp_px_us();
            let sk = ipx_snd(k);
            let pos_1 = srq_n;
            if nb > 1 && imp_sqn < 256 {
                pos_1 = srq_arm(sk);
            }
            let rc = recover_sender(wadd(t0, k), sk);
            srq_disarm();
            if nb > 1 && srq_n > pos_1 && imp_sqn < 256 {
                imp_sq_k[imp_sqn] = k;
                imp_sq_p[imp_sqn] = pos_1;
                imp_sqn = imp_sqn + 1;
                qd = 1;
            } else if rc != IfRes.Ok {
                imp_px_pub(h_1, 3);
            } else {
                mem_copy(h_1 + 32, sk, 20);
                store64(h_1 + 24, 1);
            }
            store64(h_1 + 56, wsub(imp_px_us(), c0));
        }
        if qd == 0 {
            store8(h_1 + 52, 1);
        }
        if imp_sqn >= nb {
            imp_px_sq_resolve();
        }
        imp_px_beat(w);
        k = wadd(k, nw);
        it = it + 1;
    }
    imp_px_sq_resolve();
    imp_px_beat(w);
    exec_par_keep(1);
    imp_px_lanes(w, txs, n);
    let x0 = imp_px_xptr0();
    let nx = 0;
    let pos_2 = 0;
    k = 0;
    while k < n fuel IMP_MAX_TX {
        let h_2 = ipx_h(k);
        while load8(h_2 + 52) == 0 fuel 18446744073709551615 {
            syscall6(24, 0, 0, 0, 0, 0, 0);
        }
        if imp_wm_cur != 0 && imp_wm_quit() == 1 {
            break;                   // the build's committer stopped
        }
        let mine = 0;
        if ipx_sys(k) == 0 && load64(h_2) != 3 {
            if ipx_need(k) == 1 {
                mem_copy(ipx_snd(k), h_2 + 32, 20);
            }
            if imp_px_assign(k) == w {
                mine = 1;
            }
        } else if k % nw == w && load64(h_2) == 0 {
            imp_px_pub(h_2, 2);
        }
        if mine == 1 && ipx_skip(k) == 1 {
            store64(h_2 + 64, w + 1);
            imp_px_pub(h_2, 2);
            mine = 0;
        }
        let xp = 0;
        if imp_px_xptr == 1 && ipx_sys(k) == 0 && ipx_tg_ld(k) == PX_TEXP {
            xp = 1;
        }
        if mine == 1 && xp == 1 {
            imp_px_xset(wadd(wadd(x0, nx), tcy_par_x()));
        }
        nx = wadd(nx, xp);
        if mine == 1 {
            let c1 = imp_px_us();
            let room = wsub(PX_WREG, pos_2);
            let rp = mem_sl(reg, PX_WREG, pos_2, room);
            let len = exec_par_run(wadd(t0, k), ipx_snd(k), env, rp, room);
            let tag = w + 1;
            if exec_par_stat(5) != 0 {
                tag = tag | 256;
            }
            store64(h_2 + 64, tag);
            if len != 0 {
                store64(h_2 + 8, wadd(PX_HREG + PX_WREG * w, pos_2));
                store64(h_2 + 16, len);
                pos_2 = wadd(wadd(pos_2, len), imp_px_bloom(h_2, rp, room, len));
            }
            store64(h_2 + 56, load64(h_2 + 56) | wmul(wsub(imp_px_us(), c1), 4294967296));
            if len != 0 {
                imp_px_pub(h_2, 1);
            } else {
                imp_px_pub(h_2, 2);
            }
        }
        imp_px_beat(w);
        k = k + 1;
    }
    if imp_px_trust == 0 || imp_px_shd >= 2 {
        imp_px_shard(w, n);      // with the trusted commit, marks only for TL_PAR_SHARD=2 and 3
    }
    store64(imp_px_slots() + 8 * (PX_MAXW + w), pos_2);
    if imp_px_role == 0 {
        syscall6(231, 0, 0, 0, 0, 0, 0);
    }
    return 0;
}

// Worker: the logs bloom of the record at rec (len bytes) right after it
// (header h byte 54 set), so the committer's receipt copies it: the bytes
// used (0 when there is no room or the logs do not parse).
@total @span(h, PX_HDR, rec, cap) fn imp_px_bloom(h: u64, rec: u64, cap: u64, len: Len) -> u64 {
    if len < 32 || len >= cap || cap - len < 256 || cap > PX_WREG {
        return 0;
    }
    let b = mem_sl(rec, cap, len, 256);
    let i = 0;
    while i < 32 fuel 32 {
        store64(b + 8 * i, 0);
        i = i + 1;
    }
    let lo = load64(rec + 24);
    if lo >= len || len - lo < 8 {
        return 0;
    }
    let ll = load64(mem_sl(rec, cap, lo, 8));
    let lq = lo + 8;
    if ll > PX_WREG || ll > wsub(len, lq) {
        return 0;
    }
    if ll != 0 && imp_logs_bloom(b, mem_sl(rec, cap, lq, ll), ll) != 0 {
        return 0;
    }
    store8(h + 54, 1);
    // the receipt's RLP after its status and cumulative gas (the bloom as a
    // string, then the log list), 8-byte length first, so the committer
    // writes only those two (imp_receipt_put)
    let room = cap - len;
    let used = 256;
    let tl = 260;
    if ll != 0 {
        tl = 259 + ll;
    }
    let f = 0;
    if room >= used + 8 + tl + 8 {
        let q = mem_sl(rec, cap, len + used, tl + 8);
        store64(q, tl);
        store8(q + 8, 0xb9);
        store8(q + 9, 1);
        store8(q + 10, 0);
        mem_copy(q + 11, b, 256);
        if ll == 0 {
            store8(q + 267, 0xc0);
        } else {
            mem_copy(q + 267, rec + lq, ll);
        }
        used = used + 8 + (tl + 7) / 8 * 8;
        f = 2;
    }
    if used > room {
        return 0;
    }
    let ol = room - used;
    let out = mem_sl(rec, cap, len + used, ol);
    let x = exec_par_index(mem_sl(rec, cap, 0, len), len, out, ol);
    if x != 0 {
        f = f | 1;               // its fast-commit index after them
    }
    store8(h + 55, f);
    return wadd(used, x);
}

// A worker publishes the state v of the record at header h: the store,
// then a FUTEX_WAKE when the committer sleeps on that header (imp_px_nap
// set the shared word at imp_px_slots() + 16 * PX_MAXW to h). The wake is
// the hint; a wake missed because the store and the load passed each other
// costs the committer one PX_NAP_NS timeout, never a result.
// Worker w made progress (a sender, a transaction, a mirror entry): its
// own word, which only it writes; the committer's wait (imp_px_exec) gives
// a record up only once no worker's word moved for PX_LATE_NAPS naps.
@total fn imp_px_beat(w: u64) -> u64 {
    if w >= PX_MAXW || imp_px_mem == 0 {
        return 0;
    }
    let a = imp_px_slots() + PX_BEAT_OFF + 8 * w;
    store64(a, wadd(load64(a), 1));
    return 0;
}
@total fn imp_px_beats() -> u64 {
    let s = 0;
    let w = 0;
    let sl = imp_px_slots();
    while w < imp_px_w && w < PX_MAXW fuel PX_MAXW {
        s = wadd(s, load64(sl + PX_BEAT_OFF + 8 * w));
        w = w + 1;
    }
    return s;
}

@total @span(h, 8) fn imp_px_pub(h: u64, v: u64) -> u64 {
    store64(h, v);
    if imp_px_nowk == 0 && load64(imp_px_slots() + 16 * PX_MAXW) == h {
        imp_px_futex(h, 1, 1, 0);
    }
    return 0;
}

// The committer sleeps (futex(2) FUTEX_WAIT, at most PX_NAP_NS) while the
// record at header h is still pending (state 0); its worker's imp_px_pub
// wakes it. The kernel compares the state under its futex lock, so a
// record already in returns at once.
@total @span(h, 8) fn imp_px_nap(h: u64) -> u64 {
    let wk = imp_px_slots() + 16 * PX_MAXW;
    store64(wk, h);
    if load64(h) == 0 {
        imp_px_futex(h, 0, 0, PX_NAP_NS);
    }
    store64(wk, 0);
    return 0;
}

// Worker w waits until every worker set its word at km + off to ep: a
// few sched_yield(2) looks, then futex(2) FUTEX_WAIT on the word it waits
// for (shared, not private: km is MAP_SHARED across the forked workers).
// Each worker wakes its own word's waiters after its store, and the kernel
// compares the word under its futex lock, so a store before the wait
// returns EAGAIN and a wake is never lost.
@halts("unreviewed") fn imp_px_bar(off: Off, w: u64, ep: u64) -> u64 {
    let km = ipx_kmm();
    if off > 512 || w >= PX_MAXW {
        exit(95);
    }
    let me = km + off + 8 * w;
    store64(me, ep);
    imp_px_futex(me, 1, 2147483647, 0);
    let v = 0;
    while v < imp_px_w && v < PX_MAXW fuel PX_MAXW {
        let a = km + off + 8 * v;
        let i = 0;
        let c = load64(a);
        while c != ep fuel 18446744073709551615 {
            if i < PX_BAR_SPIN {
                syscall6(24, 0, 0, 0, 0, 0, 0);
                i = i + 1;
            } else {
                imp_px_futex(a, 0, c, 0);    // sleeps only while the word is still c
            }
            c = load64(a);
        }
        v = v + 1;
    }
    return 0;
}

// Worker w of the sharded commit (see imp_px_kmem), after its n txs.
const PX_KMSZ = 671158272;   // 4096 + PX_MAXW * (8 * PX_KLN + PX_KTB)
@halts("unreviewed") @span(return, PX_KMSZ) fn ipx_kmm() -> u64 {
    if imp_px_kmem == 0 { exit(95); }
    return imp_px_kmem;
}
@total fn imp_px_shard(w: u64, n: u64) -> u64 {
    if imp_px_kmem == 0 {
        return 0;
    }
    let km = ipx_kmm();
    let nw = imp_px_w;
    if nw == 0 || nw > PX_MAXW || w >= nw || n > IMP_MAX_TX {
        return 0;
    }
    let ep = wadd(imp_px_blocks, 1);     // the committer counts this block after the forks
    if imp_px_ep != 0 {
        ep = imp_px_ep;
    }
    let lo0 = 4096 + w * 8 * PX_KLN;     // this worker's list
    let tabs = 4096 + nw * 8 * PX_KLN;
    let c = 0;
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        let h_1 = ipx_h(k);
        if c < PX_KLN && load64(h_1) == 1 && (load64(h_1 + 64) & 255) == w + 1 {
            let rl_1 = load64(h_1 + 16);
            let ob = 8 * (PX_KLN - c);
            let got = exec_par_wkeys(ipx_rec(load64(h_1 + 8), rl_1), rl_1, mem_sl(km, PX_KMSZ, lo0 + 8 * c, ob), ob);
            c = wadd(c, got);
        }
        k = k + 1;
    }
    store64(km + 8 * w, c);
    imp_px_bar(256, w, ep);
    let v = 0;
    let cnt = 0;
    while v < nw fuel PX_MAXW {
        let cv_1 = load64(km + 8 * v);
        if cv_1 > PX_KLN {
            return 0;                    // a list overflowed: nothing is marked
        }
        let l_1 = km + 4096 + v * 8 * PX_KLN;
        let i_1 = 0;
        while i_1 < cv_1 fuel PX_KLN {
            if (load64(l_1 + 8 * i_1) >> 40) % nw == w {
                cnt = wadd(cnt, 1);
            }
            i_1 = i_1 + 1;
        }
        v = v + 1;
    }
    let cap = 64;
    let j = 0;
    while cap < wmul(2, cnt) && j < 64 fuel 64 {
        cap = wmul(cap, 2);
        j = j + 1;
    }
    let tab = km + tabs + w * PX_KTB;
    exec_par_kinit(tab, cap);
    v = 0;
    while v < nw fuel PX_MAXW {
        let cv_2 = load64(km + 8 * v);
        if cv_2 > PX_KLN {
            return 0;
        }
        let l_2 = km + 4096 + v * 8 * PX_KLN;
        let i_2 = 0;
        while i_2 < cv_2 fuel PX_KLN {
            let x = load64(l_2 + 8 * i_2);
            if (x >> 40) % nw == w {
                exec_par_kput(tab, x, v);
            }
            i_2 = i_2 + 1;
        }
        v = v + 1;
    }
    imp_px_bar(512, w, ep);
    k = 0;
    while k < n fuel IMP_MAX_TX {
        let h_2 = ipx_h(k);
        if load64(h_2) == 1 && (load64(h_2 + 64) & 255) == w + 1 {
            let rl_2 = load64(h_2 + 16);
            store8(h_2 + 53, exec_par_cls(ipx_rec(load64(h_2 + 8), rl_2), rl_2, km + tabs, nw * PX_KTB, nw, w));
        }
        k = k + 1;
    }
    return 0;
}

// Worker w: its txs, then exit without flushing anything.
// Worker scratch at the start of a worker: exec's hash indexes fresh
// (handler.tl exec_fork_fresh), and the shared pages it will write
// faulted in by one MADV_POPULATE_WRITE each instead of one fault per
// page: the headers of the block's txs, and the start of its record
// region, sized by the record bytes per tx of the last parallel block
// (imp_px_rate), through node/hex.tl nd_prefault. A kernel without the
// advice faults them as before.
var imp_px_bpt: u64;        // record bytes per tx (the last parallel block's, with slack; 0: 8192)
var imp_px_lastn: u64;      // txs of the last parallel block

@total fn imp_px_fresh(w: u64, n: u64) -> u64 {
    if imp_px_role == 0 {
        exec_fork_fresh();           // a persistent worker's indexes are its own already (node/vpx.tl)
    }
    let nw = imp_px_w;
    if n > IMP_MAX_TX || nw == 0 {
        return 0;
    }
    nd_prefault(ipx_mem(), PX_HDR * n, 0);
    let bpt = imp_px_bpt;
    if bpt == 0 {
        bpt = 8192;
    }
    let est = wmul(bpt, n / nw + 1);
    est = wadd(est, est / 4);
    if est > PX_WREG {
        est = PX_WREG;
    }
    nd_prefault(ipx_reg(w), est, 0);
    return 0;
}

// Parent, before a parallel block's forks: the record bytes per tx its
// workers wrote last time (each worker's total in its slot after the pid
// slots), and those slots cleared.
@total fn imp_px_rate(n: u64) -> u64 {
    let sl = imp_px_slots();
    let sum = 0;
    let w = 0;
    while w < imp_px_w && w < PX_MAXW fuel PX_MAXW {
        let a = sl + 8 * PX_MAXW + 8 * w;
        let v = load64(a);
        if v < PX_WREG {
            sum = wadd(sum, v);
        }
        store64(a, 0);
        w = w + 1;
    }
    if imp_px_lastn > 0 && sum > 0 {
        imp_px_bpt = wadd(sum / imp_px_lastn, 64);
    }
    imp_px_lastn = n;
    return 0;
}

@run(report) @halts("unreviewed") fn imp_px_child(w: u64, txs: u64, n: u64, env: u64) -> u64 {
    // the death signal is armed already (imp_pdeath: imp_px_start, imp_px_spawn)
    if_txquiet = 1;
    imp_px_fresh(w, n);
    if imp_px_aff == 1 {
        return imp_px_child_aff(w, txs, n, env);
    }
    let nw = imp_px_w;
    if n > IMP_MAX_TX || w >= PX_MAXW || nw == 0 {
        exit(95);
    }
    let reg = ipx_reg(w);
    let t0 = pool_v(txs);
    let pos = 0;
    let k = w;
    let it = 0;
    while k < n && it < IMP_MAX_TX fuel IMP_MAX_TX {
        let h = ipx_h(k);
        let t = wadd(t0, k);
        let ok = 1;
        let c0 = imp_px_us();
        if ipx_sys(k) == 1 {
            ok = 0;
            imp_px_pub(h, 2);
        } else if ipx_need(k) == 1 {
            let sk = ipx_snd(k);
            if recover_sender(t, sk) != IfRes.Ok {
                ok = 0;
                imp_px_pub(h, 3);
            } else {
                mem_copy(h + 32, sk, 20);
                store64(h + 24, 1);
            }
        }
        let c1 = imp_px_us();
        if ok == 1 {
            let room = wsub(PX_WREG, pos);
            let rp = mem_sl(reg, PX_WREG, pos, room);
            let len = exec_par_run(t, ipx_snd(k), env, rp, room);
            if len == 0 {
                imp_px_pub(h, 2);
            } else {
                store64(h + 8, wadd(PX_HREG + PX_WREG * w, pos));
                store64(h + 16, len);
                pos = wadd(wadd(pos, len), imp_px_bloom(h, rp, room, len));
            }
            store64(h + 56, wsub(c1, c0) | wmul(wsub(imp_px_us(), c1), 4294967296));
            if len != 0 {
                imp_px_pub(h, 1);
            }
        }
        imp_px_beat(w);
        k = wadd(k, nw);
        it = it + 1;
    }
    store64(imp_px_slots() + 8 * (PX_MAXW + w), pos);
    if imp_px_role == 0 {
        syscall6(231, 0, 0, 0, 0, 0, 0);
    }
    return 0;
}

// Forks the workers; 0 when none could start.
// A forked process that executes blocks of its own (propose.tl's
// speculative build child) takes a fresh shared mapping, so its workers'
// records never meet those of the blocks its parent verifies meanwhile,
// and forgets the parent's workers (never its to reap).
@total fn imp_px_own() -> u64 {
    if imp_px_w == 0 {
        return 0;
    }
    // the parent's mapping stays mapped here, untouched (its pages are the
    // parent's); this process's workers write a fresh one
    imp_px_mem = nd_mmap_shared(PX_MEMSZ);
    nd_pool_note(imp_px_mem, PX_MEMSZ, ND_P_IMP_PX_MEM);
    let w = 0;
    while w < PX_MAXK fuel PX_MAXK {
        px_forget(w);
        w = w + 1;
    }
    imp_px_nk = 0;
    imp_px_pg = 0;
    imp_px_pool = 0;             // the parent's persistent workers are not this process's
    imp_px_pub = 0;
    return 0;
}

// The pid slots after the worker regions (one u64 per worker; 0 not yet
// forked, all ones the fork failed).
@total @span(return, 4096) fn imp_px_slots() -> u64 {
    let m = ipx_mem();
    return m + PX_SLOT0;
}

// The worker that forks worker x (imp_px_spawn halves [lo, hi) and forks
// the upper half's first worker).
@total fn imp_px_forker(x: u64) -> u64 {
    let lo = 0;
    let hi = imp_px_w;
    let it = 0;
    while lo < hi && hi - lo > 1 && it < 8 fuel 8 {
        let mid = wadd(lo, (hi - lo) / 2);
        if x >= mid {
            if x == mid {
                return lo;
            }
            lo = mid;
        } else {
            hi = mid;
        }
        it = it + 1;
    }
    return 0;
}

// In a forked child, first: SIGKILL when the process it works for (pp, its
// parent) dies (PR_SET_PDEATHSIG), and exit at once when pp died before
// the prctl (the child then belongs to init or a subreaper). Workers in a
// process group of their own (imp_px_spawn) outlive a killed group
// otherwise, holding the node's sockets (a devnet's next start fails).
//
// Its result is a PdArmed, which only imp_pdeath makes (115 elsewhere):
// every forked worker's entry (pax_worker, pax_helper, imp_px_spawn,
// fpx_worker, vpx_worker, rcw_worker, pr_fx_child) takes one, so a fork
// child that reaches its work without its death signal is a compile error
// (#518: TL_PARX's per-worker forks had none and outlived a killed
// committer). It holds until a fork (tl0c/units.tl, 118): fork(2) clears
// the death signal in the child, so a PdArmed made before a fork is stale
// in both processes, and a child passes its worker entry only one it made
// after its last fork.
//
// imp_pd_canary (par_ahead.tl pax_spawn, TL_PX_PERSIST=2 only): the
// tree's canary sets no death signal, so tests/node/par/run.sh's pdeath
// check must find its workers left.
unit PdArmed = imp_pdeath until fork;
var imp_pd_canary: u64;
@trusted("prctl(2) PR_SET_PDEATHSIG, getppid(2) and exit_group(2): no memory arguments") fn imp_pdeath(pp: u64) -> PdArmed {
    if imp_pd_canary == 0 { syscall6(157, 1, 9, 0, 0, 0, 0); }    // PR_SET_PDEATHSIG, SIGKILL
    if nd_getppid() != pp { syscall6(231, 9, 0, 0, 0, 0, 0); }    // exit_group
    return 0;
}

// imp_pdeath, then the node's listening sockets closed in this child
// (node/hex.tl nd_lfd_drop): a worker of the validator's that kept one
// would hold its port past the validator's exit
fn imp_pdeath_lfd(pp: u64) -> PdArmed {
    let a = imp_pdeath(pp);
    nd_lfd_drop(ND_LFD_CONS | ND_LFD_RPC);
    return a;
}

// Worker 0 (forked by the committer): forks the other workers in a tree,
// each a child of the committer (CLONE_PARENT) in worker 0's process
// group, so the committer forks once per block and the page-table copies
// of the other forks run beside it. Each fork's pid goes to its slot
// before the forker does anything else; a failed fork marks its whole
// subtree failed.
@total fn imp_px_spawn(txs: u64, n: u64, env: u64, armed: PdArmed) -> u64 {
    imp_px_proc(109, 0, 0);             // setpgid(0, 0)
    let sl = imp_px_slots();
    let lo = 0;
    let hi = imp_px_w;
    if hi > PX_MAXW {
        hi = PX_MAXW;
    }
    let it = 0;
    while lo < hi && hi - lo > 1 && it < 8 fuel 8 {
        let mid = wadd(lo, (hi - lo) / 2);
        let pid = wsub(0, 11);                          // EAGAIN
        if mid != imp_px_nofk {
            pid = imp_px_proc(56, 32785, 0);            // clone(CLONE_PARENT | SIGCHLD)
        }
        if pid == 0 {
            armed = imp_pdeath_lfd(imp_px_ppid);        // the committer's child too
            lo = mid;
        } else {
            if slt(pid, 0) == 1 {
                let v = wadd(mid, 1);
                while v < hi && v < PX_MAXW fuel PX_MAXW {
                    store64(sl + 8 * v, 18446744073709551615);
                    v = v + 1;
                }
                pid = 18446744073709551615;
            }
            if mid < PX_MAXW {
                store64(sl + 8 * mid, pid);
            }
            hi = mid;
        }
        it = it + 1;
    }
    imp_px_child(lo, txs, n, env);
    return 0;
}

@nondeterministic("forks the per-block TL_PAR workers (fork, setpgid); when fewer start than asked the block runs without them, with the same results") fn imp_px_start(txs: u64, n: u64, env: u64) -> u64 {
    if imp_px_pool == 1 {
        // persistent workers (node/vpx.tl): this block only when it was
        // handed to them (headers cleared there), else run it alone
        // (a build only when its builder posted it: imp_wm_hand)
        if imp_build == 1 {
            if imp_wm_pend == 0 {
                imp_px_nk = 0;
                return 0;
            }
        } else if imp_px_pub == 0 || mem_eq(bufaddr(imp_hash), bufaddr(imp_px_pdig), 32) == 0 {
            imp_px_nk = 0;
            return 0;
        } else {
            imp_px_pub = 0;
        }
        imp_px_nk = imp_px_wcap();
        imp_px_wfold();
        imp_px_blocks = wadd(imp_px_blocks, 1);
        imp_px_dall = 0;
        imp_px_bad = 0;
        let j_1 = 0;
        while j_1 < PX_MAXW fuel PX_MAXW {
            imp_px_div[j_1] = 0;
            j_1 = j_1 + 1;
        }
        imp_px_run0 = imp_px_run;
        imp_px_ndiv0 = imp_px_ndiv;
        exec_par_begin(1);
        return imp_px_nk;
    }
    if n > IMP_MAX_TX {
        px_exit(95);
        return 0;
    }
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        ipx_hclear(k);
        k = k + 1;
    }
    flush();
    imp_px_nk = 0;
    imp_px_rate(n);
    // the workers never touch the trie pool (store/state.tl state_fork_skip)
    let f0 = imp_px_us();
    let sl = imp_px_slots();
    let nw = imp_px_wcap();
    let w = 0;
    while w < nw fuel PX_MAXW {
        store64(sl + 8 * w, 0);
        imp_px_unk[w] = 0;
        w = w + 1;
    }
    st_q_turn();                 // the block's new slot entries go in a small table
    state_fork_skip(1);
    exec_fork_wipe(1);
    imp_px_ppid = nd_getpid();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        imp_px_spawn(txs, n, env, imp_pdeath_lfd(imp_px_ppid));
    }
    exec_fork_wipe(0);
    if slt(pid, 0) == 0 {
        imp_px_proc(109, pid, pid);    // setpgid, also done by worker 0 itself
        imp_px_pg = pid;
        px_set(0, pid);
        w = 1;
        while w < nw fuel PX_MAXW {
            imp_px_unk[w] = 1;
            w = w + 1;
        }
        imp_px_nk = nw;
    }
    state_fork_skip(0);
    imp_px_tfk = wadd(imp_px_tfk, wsub(imp_px_us(), f0));
    imp_px_wfold();
    imp_px_blocks = wadd(imp_px_blocks, 1);
    if imp_px_aff == 1 && imp_px_nk < imp_px_w {
        imp_px_stop();           // the assignment counts every worker
        return 0;
    }
    imp_px_dall = 0;
    imp_px_bad = 0;
    let j_2 = 0;
    while j_2 < PX_MAXW fuel PX_MAXW {
        imp_px_div[j_2] = 0;
        j_2 = j_2 + 1;
    }
    imp_px_run0 = imp_px_run;
    imp_px_ndiv0 = imp_px_ndiv;
    if imp_px_nk > 0 {
        exec_par_begin(1);
    }
    return imp_px_nk;
}
// TL_PAR's workers, at most PX_MAXW (imp_px_init caps it).
@total fn imp_px_wcap() -> u64 {
    if imp_px_w > PX_MAXW {
        return PX_MAXW;
    }
    return imp_px_w;
}

// Worker w exited (reaped here). A worker still being forked counts as
// live until its forker gave its pid, or its forker exited without giving
// it (it never ran: a failure).
@halts("unreviewed") fn imp_px_dead(w: u64) -> u64 {
    if imp_px_pool == 1 {
        return imp_px_pdone(w);
    }
    if w >= PX_MAXK {
        px_exit(95);
        return 1;
    }
    if imp_px_unk[w] == 0 {
        return imp_px_reap(w);
    }
    let d = 0;
    let x = w;
    while x < PX_MAXK && imp_px_unk[x] == 1 && d < 8 fuel 8 {
        imp_px_ch[d] = x;
        d = d + 1;
        x = imp_px_forker(x);
    }
    let sl = imp_px_slots();
    while d > 0 && d <= 8 fuel 8 {
        d = d - 1;
        let a = imp_px_ch[d];
        let f = imp_px_forker(a);
        if a < PX_MAXK && f < PX_MAXK && imp_px_unk[f] == 0 && (load64(sl + 8 * a) != 0 || imp_px_reap(f) == 1) {
            let p = load64(sl + 8 * a);
            imp_px_unk[a] = 0;
            if p == 0 || p == 18446744073709551615 {
                imp_px_bad = 1;
                p = 0;
            }
            px_set(a, p);
        }
    }
    if imp_px_unk[w] == 1 {
        return 0;
    }
    return imp_px_reap(w);
}

@halts("unreviewed") fn imp_px_reap(w: u64) -> u64 {
    if w >= PX_MAXK {
        px_exit(95);
        return 1;
    }
    let pid = imp_px_pid[w];
    if pid == 0 {
        return 1;
    }
    if syscall6(61, pid, bufaddr(imp_px_st), 1, 0, 0, 0) == pid {
        if (load64(bufaddr(imp_px_st)) & 65535) != 0 {
            imp_px_bad = 1;      // a signal or an exit code: it stopped short
        }
        px_gone(w);
        return 1;
    }
    return 0;
}

@nondeterministic("SIGKILLs and reaps (wait4) the per-block TL_PAR workers' process group and turns exec's parallel mode off: process management, not block results") @total fn imp_px_stop() -> u64 {
    if imp_px_pool == 1 {
        imp_px_nk = 0;               // persistent workers stay (node/vpx.tl)
        exec_par_begin(0);
        return 0;
    }
    // the group takes every worker, also those still forking; only while one
    // is unreaped, so its id is still ours
    let pg = imp_px_pg;
    imp_px_pg = 0;
    let r = 1;
    if pg != 0 {
        r = syscall6(61, wsub(0, pg), bufaddr(imp_px_st), 1, 0, 0, 0);   // WNOHANG: reap the exited ones
        let i_1 = 0;
        while slt(r, 0) == 0 && r != 0 && i_1 < 64 fuel 64 {
            r = syscall6(61, wsub(0, pg), bufaddr(imp_px_st), 1, 0, 0, 0);
            i_1 = i_1 + 1;
        }
    }
    if r == 0 {
        syscall6(62, wsub(0, pg), 9, 0, 0, 0, 0);
        let i_2 = 0;
        while r != wsub(0, 10) && i_2 < 1048576 fuel 1048576 {
            r = syscall6(61, wsub(0, pg), bufaddr(imp_px_st), 0, 0, 0, 0);
            if slt(r, 0) == 1 && r != wsub(0, 4) {
                r = wsub(0, 10);
            }
            i_2 = i_2 + 1;
        }
    }
    let w = 0;
    while w < PX_MAXK fuel PX_MAXK {
        imp_px_unk[w] = 0;
        if pg != 0 {
            px_gone(w);          // the group's kill and wait took it
        }
        w = w + 1;
    }
    w = 0;
    while w < imp_px_nk && w < PX_MAXK fuel PX_MAXK {
        let pid = imp_px_pid[w];
        if pid != 0 {
            syscall6(62, pid, 9, 0, 0, 0, 0);
            let i_3 = 0;
            while syscall6(61, pid, bufaddr(imp_px_st), 0, 0, 0, 0) == wsub(0, 4) && i_3 < 1048576 fuel 1048576 {
                i_3 = i_3 + 1;
            }
            px_gone(w);
        }
        w = w + 1;
    }
    imp_px_nk = 0;
    exec_par_begin(0);
    return 0;
}

// 1 when a worker stopped short (under sender affinity a worker that
// finished its own txs exits while others still run), or every worker
// exited. Cross-block phase-1 barriers require every worker to stay live.
@total fn imp_px_anydead() -> u64 {
    let w = 0;
    let live = 0;
    while w < imp_px_nk && w < PX_MAXK fuel PX_MAXK {
        if imp_px_dead(w) == 0 {
            live = wadd(live, 1);
        }
        w = w + 1;
    }
    if imp_px_bad == 1 || live == 0 || (imp_px_on == 2 && live < imp_px_nk) {
        return 1;
    }
    return 0;
}

// Worker w kept writes the committer did not take as recorded.
@total fn imp_px_leave(w: u64) -> u64 {
    if w < 16 && imp_px_div[w] == 0 {
        imp_px_div[w] = 1;
        imp_px_ndiv = wadd(imp_px_ndiv, 1);
    }
    return 0;
}

// The committer leaves out tx k (building): a worker that ran it and kept
// its writes has left the committer's state.
@nondeterministic("waits with sched_yield for a TL_PAR worker's record of transaction k, then releases its worker; gives up when a worker died") @total fn imp_px_drop(k: u64) -> u64 {
    if imp_px_aff == 0 {
        return 0;
    }
    let h = ipx_h(k);
    let i = 0;
    while load64(h) == 0 fuel 18446744073709551615 {
        i = wadd(i, 1);
        if (i & 255) == 0 && imp_px_anydead() == 1 && load64(h) == 0 {
            imp_px_dall = 1;
            return 0;
        }
        syscall6(24, 0, 0, 0, 0, 0, 0);
    }
    let tag = load64(h + 64);
    if tag >= 256 {
        imp_px_leave(wsub(tag & 255, 1));
    }
    return 0;
}

// Recovers, in order, the senders still due; 0, or the sender error.
@halts("unreviewed") fn imp_px_senders(blk: u64) -> u64 {
    let txs = fld(blk, B_TXS);
    let n = pool_l(txs);
    if n > IMP_MAX_TX {
        rt_fatal(97);
        return 0;
    }
    let t0 = pool_v(txs);
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        if ipx_need(k) == 1 {
            let s = recover_sender(wadd(t0, k), ipx_snd(k));
            ipx_need_set(k, 0);
            if s == IfRes.Unavailable {
                return ImpErr.UnavSender;
            }
            if s != IfRes.Ok {
                imp_bad_tx = k;
                return ImpErr.Sender;
            }
        }
        k = k + 1;
    }
    return 0;
}

// Tx k (t) on the committer: its record replayed, else run here.
// TL_PAR_SHARD=3 (with TL_PAR_TIME): before the committer starts, every
// record of the block and its sharded-commit mark are in, so par_ser_us is
// its serial work alone (block import only).
@total fn imp_px_waitall(n: u64) -> u64 {
    let nw = imp_px_w;
    if n > IMP_MAX_TX || nw == 0 {
        return 0;
    }
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        let h = ipx_h(k);
        let i = 0;
        while (k % nw) < imp_px_nk && (load64(h) == 0 || (load64(h) == 1 && imp_px_kmem != 0 && imp_px_aff == 1 && load8(h + 53) == 0)) fuel 18446744073709551615 {
            i = wadd(i, 1);
            if (i & 255) == 0 && imp_px_anydead() == 1 {
                return 0;
            }
            syscall6(24, 0, 0, 0, 0, 0, 0);
        }
        k = k + 1;
    }
    return 0;
}

// Transaction k's sender word (imp_senders: 32 bytes a transaction).
@insns(20) @halts("unreviewed") @span(return, IMP_KEPT_REC) fn imp_senders_m() -> u64 { if imp_senders == 0 { exit(95); } return imp_senders; }
@total @span(return, 32) @pre(k < IMP_MAX_TX) fn imp_sender_at(k: u64) -> u64 { return imp_senders_m() + 32 * k; }

// The shared TL_PAR mappings imp_px_exec reads: written by worker
// processes (header state words, records), so read through these leaves.
// Tx k's PX_HDR-byte header: in imp_px_mem's header table (ipx_h) for
// TL_PAR, or exec/par_ahead.tl's table (header imp_pa_g + k from
// IMP_PA_HDR0 of imp_pa_tab) for TL_PARX.
@halts("unreviewed") @span(return, PX_HDR) fn imp_px_hdr(k: u64) -> u64 {
    if imp_px_on == 2 {
        let g = imp_pa_g;
        if g >= 4294967296 || k >= IMP_MAX_TX { exit(95); }
        return imp_pa_at(IMP_PA_HDR0 + PX_HDR * (g + k), PX_HDR);
    }
    return ipx_h(k);
}
// exec/par_ahead.tl PAX_POS (byte 1080 of its table, TL_PARX on): the
// committer's position.
@total fn imp_pa_pos(k: u64) -> u64 {
    store64(imp_pa_at(1080, 8), (imp_pa_gen << 32) | wadd(imp_pa_g, k));
    return 0;
}
// The n bytes at offset off of the mapping the workers' records are in:
// imp_px_mem's (TL_PAR) or imp_pa_tab's (TL_PARX).
@span(return, n) fn imp_px_mrec(off: Off, n: u64) -> u64 {
    if imp_px_on == 2 {
        return imp_pa_at(off, n);
    }
    return ipx_rec(off, n);
}
// A TL_PAR worker's record behind header h: words 8 and 16 give its offset
// in imp_px_mem and its length; its write index follows it (+ 256, past an
// optional receipt tail when bit 2 of byte 55 is set: a length word, then
// that many bytes padded to 8): the index's offset, and its length (a count
// word c, then 16 + 8 c bytes).
@halts("unreviewed") @span(h, PX_HDR) fn imp_px_fxo(h: u64) -> u64 {
    let o = wadd(wadd(load64(h + 8), load64(h + 16)), 256);
    if (load8(h + 55) & 2) != 0 {
        let tl = load64(ipx_rec(o, 8));
        if tl > PX_MEMSZ { exit(95); }
        o = wadd(wadd(o, 8), (tl + 7) / 8 * 8);
    }
    return o;
}
@halts("unreviewed") fn imp_px_fxn(fo: u64) -> u64 {
    let c = load64(ipx_rec(fo, 8));
    if c >= 67108864 { exit(95); }
    return 16 + 8 * c;
}
// exec_par_trust on header h's record and write index (TL_PAR).
@span(h, PX_HDR, env, 8) fn imp_px_trust_rec(h: u64, env: u64, w1: u64) -> u64 {
    let fo = imp_px_fxo(h);
    let fl = imp_px_fxn(fo);
    let n = load64(h + 16);
    return exec_par_trust(ipx_rec(load64(h + 8), n), n, env, w1, ipx_rec(fo, fl), fl);
}
// exec_par_fidx on header h's write index (TL_PAR).
@span(h, PX_HDR) fn imp_px_fidx_rec(h: u64) -> u64 {
    let fo = imp_px_fxo(h);
    let fl = imp_px_fxn(fo);
    return exec_par_fidx(ipx_rec(fo, fl), fl);
}
// exec_par_commit (fore 0) or exec_par_ofore (fore 1) on header h's record.
@span(h, PX_HDR, env, 8) fn imp_px_commit_rec(h: u64, env: u64, fore: u64) -> u64 {
    let n = load64(h + 16);
    let rec = imp_px_mrec(load64(h + 8), n);
    if fore == 1 {
        return exec_par_ofore(rec, n);
    }
    return exec_par_commit(rec, n, env);
}

@nondeterministic("the committer's wait on the TL_PAR workers for transaction k: spins with sched_yield and naps until a worker publishes its record, else runs it here; which side runs it depends on timing, and a worker's record is committed only through exec_par_trust or exec_par_commit's checks") @pre(k < IMP_MAX_TX) @span(env, BE_SIZE) fn imp_px_exec(k: u64, t: u64, env: u64) -> u64 {
    let h = imp_px_hdr(k);
    let w = 0;
    if imp_px_on == 2 {
        // exec/par_ahead.tl PAX_POS: the workers skip what is behind this
        imp_pa_pos(k);
        if imp_px_nk > 0 {
            w = wadd(imp_pa_g, k) % imp_px_nk;
        }
        let o = load64(h + 24);
        if o != 0 && o <= imp_px_nk {
            w = o - 1;
        }
    } else if imp_px_w > 0 {
        w = k % imp_px_w;
    }
    let i = 0;
    let nn = 0;                  // naps on this record with no worker's beat moving (imp_px_on 1)
    let na = 0;                  // naps on it
    let b0 = 0;                  // the workers' beats at the last nap
    let t0 = imp_px_us();
    let tw0 = 0;                 // imp_px_ww's clock at the first look that waits
    while imp_px_state(h) == 0 fuel 18446744073709551615 {
        if w >= imp_px_nk {
            break;
        }
        if imp_px_on == 1 && imp_px_dall == 1 {
            // the block's workers were given up (dead, stopped short or
            // late): what is in is taken, nothing is waited for
            imp_px_n1self = wadd(imp_px_n1self, 1);
            break;
        }
        if imp_px_on == 2 && imp_pa_wait == 0 {
            // the record is not in: run it here (recovering the sender too
            // when no worker has yet), never waiting for a worker
            if load64(h + 64) == imp_pa_gen {
                imp_px_late = wadd(imp_px_late, 1);
            } else {
                imp_px_self = wadd(imp_px_self, 1);
            }
            break;
        }
        if tw0 == 0 {
            tw0 = imp_now_us();
        }
        i = wadd(i, 1);
        // asleep (imp_px_on 1, past PX_NAP_SPIN looks) the dead check
        // comes every 16 naps instead of every 256 looks
        let nap = 0;
        if imp_px_on == 1 && i > PX_NAP_SPIN {
            nap = 1;
        }
        if nap == 1 {
            cr_wk(CR_SLEEP, CR_WSLOT + w);
        } else {
            cr_wk(CR_SPIN, CR_WSLOT + w);
        }
        let chk = 0;
        if (i & 255) == 0 || (nap == 1 && (i & 15) == 0) {
            chk = 1;
        }
        if chk == 1 && imp_px_on == 1 && imp_px_aff == 1 && imp_px_anydead() == 1 && imp_px_state(h) == 0 {
            imp_px_dall = 1;
            break;
        }
        // A live owner may be waiting at the phase-1 barrier for a dead sibling.
        if chk == 1 && imp_px_on == 2 && imp_px_state(h) == 0 && imp_px_anydead() == 1 {
            break;
        }
        let ow = load64(h + 24);
        if chk == 1 && imp_px_on == 2 && ow != 0 && ow <= imp_px_nk {
            w = ow - 1;                  // TL_PX_SCHED may set the owner after phase 1
        }
        if chk == 1 && (imp_px_on != 1 || imp_px_aff == 0) && imp_px_dead(w) == 1 && imp_px_state(h) == 0 {
            break;
        }
        // waiting: the last block's slot entries go into the big table
        // first (store/state.tl st_q_step), a few per look
        if st_q_step(PX_QSTEP) != 0 {
            i = 0;
        } else if st_pop_step() != 0 {
            // then the tables' pages the pool fork shared (store/state.tl st_pop_arm)
            i = 0;
        } else if nap == 1 {
            if imp_px_pool == 1 {
                // persistent workers (no fork on the way): a record no
                // worker is getting closer to is run here, and every later
                // record of the block taken with its reads checked
                let bt = imp_px_beats();
                if bt != b0 {
                    b0 = bt;
                    nn = 0;
                }
                if nn >= PX_LATE_NAPS || na >= PX_LATE_CAP {
                    imp_px_n1late = wadd(imp_px_n1late, 1);
                    imp_px_dall = 1;
                    break;
                }
            }
            imp_px_nap(h);
            nn = wadd(nn, 1);
            na = wadd(na, 1);
            imp_px_n1nap = wadd(imp_px_n1nap, 1);
        } else {
            syscall6(24, 0, 0, 0, 0, 0, 0);
        }
    }
    cr_resume();
    if tw0 != 0 {
        let tw1 = imp_now_us();
        if tw1 >= tw0 && imp_px_ww < 9223372036854775808 {
            imp_px_ww = wadd(imp_px_ww, tw1 - tw0);
        }
        imp_px_wn = wadd(imp_px_wn, 1);
    }
    let st = imp_px_state(h);
    if imp_px_on == 2 && st == 0 {
        // Any pending fallback may race a live worker, including a WAIT exit
        // after sibling loss. Resolve its eventual writes before later records.
        imp_po_push(wadd(imp_pa_g, k));
    }
    let kind = pool_k(t);
    imp_px_mt = (kind == FieldKind.TxL) * (st == 1) * load8(h + 52);   // a kept one's record: its worker's facts (imp_px_meta)
    if kind == FieldKind.TxL && imp_px_mt == 0 {
        imp_px_mt = imp_px_meta(t, 1);   // none: its own, which decodes it
    }
    let tag = 0;
    if imp_px_on == 1 {
        tag = load64(h + 64);
    }
    let full = imp_px_dall;
    let tl = tag & 255;
    if imp_px_aff == 1 && tl != 0 {
        w = tl - 1;
        if w < 16 {
            full = full | imp_px_div[w];
        }
    }
    if imp_px_xptr == 1 && ((imp_px_mt & 2) != 0 || (kind != FieldKind.TxL && imp_px_ltag(t) == PX_TEXP)) {
        full = 2 - full;                 // its read of the ring pointer a guess: 1 (already full) every read checked, 2 that one by value in the trusted commit
    }
    let nd = imp_px_need_m();
    let snd = imp_sender_at(k);
    if load8(nd + k) == 1 {
        if (st != 0 || (imp_px_on == 2 && load64(h + 64) == imp_pa_gen)) && st != 3 && load64(h + 24) != 0 {
            hd_copy(snd, h + 32, 20);
        } else if recover_sender(t, snd) != IfRes.Ok {
            return IfRes.Unavailable;       // imp_execute recovers it again and reports it
        }
        store8(nd + k, 0);
    }
    let t1 = imp_px_us();
    imp_px_tw = wsub(wadd(imp_px_tw, t1), t0);
    let h56 = load64(h + 56);
    imp_px_wr = wadd(imp_px_wr, h56 & 4294967295);
    imp_px_wx = wadd(imp_px_wx, h56 >> 32);
    if tl != 0 && tl <= 16 {
        let tw = tl - 1;
        imp_px_bwt[tw] = wadd(imp_px_bwt[tw], h56 >> 32);
        imp_px_bwn[tw] = wadd(imp_px_bwn[tw], 1);
    }
    let own = 0;                 // the record's worker + 1 (window owners)
    let h24 = load64(h + 24);
    if imp_px_on == 2 && h24 != 0 && h24 <= imp_px_nk {
        own = h24;
    }
    if imp_px_on == 2 && st == 2 && own != 0 && load64(h + 16) == 1 {
        imp_po_taint(own - 1);   // ran with writes, no record (exec_par_rok)
    }
    if st == 1 {
        exec_par_full(full);
        if own != 0 {
            imp_po_resolve(own - 1);
            if imp_po_tn[own - 1] == 0 {
                exec_par_own(own);
            }
        }
        let j = 0;
        let tm0 = imp_px_us();
        while imp_px_on == 1 && imp_px_shd >= 2 && imp_px_kmem != 0 && imp_px_aff == 1 && imp_px_dall == 0 && load8(h + 53) == 0 fuel 18446744073709551615 {
            j = wadd(j, 1);
            if (j & 255) == 0 && imp_px_anydead() == 1 && load8(h + 53) == 0 {
                break;
            }
            syscall6(24, 0, 0, 0, 0, 0, 0);
        }
        if tm0 != 0 {
            let tm1 = imp_px_us();
            imp_px_tm = wsub(wadd(imp_px_tm, tm1), tm0);
            t1 = tm1;
        }
        if imp_px_on == 1 && imp_px_trust == 1 && imp_px_aff == 1 && full != 1 && imp_px_run == imp_px_run0 && imp_px_ndiv == imp_px_ndiv0 && imp_px_dall == 0 && (load8(h + 55) & 1) == 1 {
            if imp_px_trust_rec(h, env, w + 1) == IfRes.Ok {
                let t3 = imp_px_us();
                imp_px_tc = wsub(wadd(imp_px_tc, t3), t1);
                imp_px_rep = wadd(imp_px_rep, 1);
                if load8(h + 54) == 1 {
                    imp_px_rb = wadd(wadd(imp_px_mem, load64(h + 8)), load64(h + 16));
                    if (load8(h + 55) & 2) != 0 {
                        imp_px_rt = wadd(imp_px_rb, 256);
                    }
                }
                return IfRes.Ok;
            }
        }
        if imp_px_on == 1 && full == 0 && imp_px_aff == 1 && load8(h + 53) == 1 && imp_px_run == imp_px_run0 && imp_px_ndiv == imp_px_ndiv0 {
            exec_par_fast(1);            // sharded commit: no other worker wrote its reads
            if (load8(h + 55) & 1) == 1 {
                imp_px_fidx_rec(h);
            }
            imp_px_nfast = wadd(imp_px_nfast, 1);
        }
        let r = imp_px_commit_rec(h, env, 0);
        exec_par_own(0);
        if imp_px_on == 2 && r == IfRes.Invalid {
            imp_px_commit_rec(h, env, 1);    // refused: its writes stay in its worker's state
        }
        let t2 = imp_px_us();
        imp_px_tc = wsub(wadd(imp_px_tc, t2), t1);
        t1 = t2;
        if r == IfRes.Ok {
            imp_px_rep = wadd(imp_px_rep, 1);
            if imp_px_on == 1 && load8(h + 54) == 1 {
                imp_px_rb = wadd(wadd(imp_px_mem, load64(h + 8)), load64(h + 16));
                if (load8(h + 55) & 2) != 0 {
                    imp_px_rt = wadd(imp_px_rb, 256);
                }
            }
            return IfRes.Ok;
        }
        if r == IfRes.Unavailable {
            return r;
        }
        if imp_px_on == 2 {
            imp_px_inv = wadd(imp_px_inv, 1);
            if (imp_pxs_sx() & 2) != 0 && dec_txl(t) == 0 {
                imp_pxs_why(t, snd);
            }
        }
    }
    if tag >= 256 {
        imp_px_leave(w);
    }
    exec_par_sync();
    imp_px_run = wadd(imp_px_run, 1);
    let crl = cr_ev(CR_LOCAL, 0);
    let rl = exec_tx(t, snd, env);
    cr_back(crl);
    imp_px_tl = wsub(wadd(imp_px_tl, imp_px_us()), t1);
    return rl;
}

// Import keeps its existing policy. Builders batch only the ordinary serial,
// non-deferred path. Warm builds (current worker generation or pending posted
// build) are excluded, including hot-veto fallback.
@total @bound(64) fn imp_block_writeback(build: u64, defer: u64, par: u64, per_tx: u64, record: u64) -> u64 {
    if par != 0 || per_tx != 0 {
        return 0;
    }
    if build == 0 {
        return 1;
    }
    if build == 1 && defer == 0 && record == 0 {
        return 1;
    }
    return 0;
}

// imp_execute1's per-transaction buffers (span globals made by imp_init and
// imp_px_init; these halt before those ran).
const IMP_HINT_BYTES = 1376256;  // IMP_MAX_TX * 21
const IMP_HX_BYTES = 2752512;    // IMP_MAX_TX * HD_HX
@halts("unreviewed") @span(return, IMP_MAX_TX) fn imp_skip_m() -> u64 { if imp_skip == 0 { exit(95); } return imp_skip; }
@halts("unreviewed") @span(return, IMP_MAX_TX) fn imp_px_need_m() -> u64 { if imp_px_need == 0 { exit(95); } return imp_px_need; }
@halts("unreviewed") @span(return, IMP_HINT_BYTES) fn imp_hint_m() -> u64 { if imp_hint == 0 { exit(95); } return imp_hint; }
@halts("unreviewed") @span(return, IMP_HX_BYTES) fn imp_hx_m() -> u64 { if imp_hx == 0 { exit(95); } return imp_hx; }
@halts("unreviewed") @span(return, 32) fn imp_b_rroot_m() -> u64 { if imp_b_rroot == 0 { exit(95); } return imp_b_rroot; }
// The block's state calls (node/iface.tl; the backends are @legacy).
fn imp_st_begin(number: BlockNum, proot: u64) -> u64 {
    return state_begin_block(number, proot);
}
@span(out32, 32) fn imp_st_root(out32: u64) -> u64 {
    return state_root(out32);
}


// crates/evm/src/block.rs apply_pre_execution_changes (T14): a block whose
// header carries a consensus context (every proposed block: consensus
// refuses one without) names as its beneficiary the fee recipient
// ValidatorConfigV2 holds for the context's proposer key in the parent
// state (node/dkg.tl dkg_fee_recipient). 0 when it does or the header has
// no context (from T14 a tl proposer without a proposer key writes none:
// node/propose.tl pr_block_w); ImpErr.Beneficiary
// when it does not or the proposer has no record (or V2 storage the Rust
// read refuses); ImpErr.UnavState when a read is unavailable.
fn imp_benef_check(hdr: TempoHdr, num: u64) -> u64 {
    if pool_l(hdr) <= H_CTX {
        return 0;
    }
    let pk = fld(fld(hdr, H_CTX), 3);
    let bf = fld(imp_inner(hdr), I_BENEFICIARY);
    if pool_l(pk) != 32 || pool_l(bf) != 20 {
        return ImpErr.Beneficiary;
    }
    let r = dkg_fee_recipient(num, pool_span(pk, 32), mem_sl(bufaddr(imp_fr), 32, 0, 20));
    if r == DkgRes.Unavailable {
        return ImpErr.UnavState;
    }
    if r != 0 || mem_eq(pool_span(bf, 20), bufaddr(imp_fr), 20) == 0 {
        return ImpErr.Beneficiary;
    }
    imp_fr_checked = wadd(imp_fr_checked, 1);
    return 0;
}

@run(report) @roots(report) fn imp_execute1(blk: u64) -> u64 {
    // A block that failed after trie_begin left its receipts trie open:
    // close it so trie nesting stays balanced.
    if imp_trie_open == 1 {
        trie_root(imp_root_m());
        imp_trie_open = 0;
    }
    let hdr = fld(blk, 0);
    let inner = imp_inner(hdr);
    let txs = fld(blk, B_TXS);
    let n = pool_l(txs);
    imp_exec_reached = 0;
    imp_rq_on = 0;
    imp_gas_sum = 0;
    hd_hx_n = 0;
    let hinted = 0;
    if imp_hint_n == n {
        hinted = 1;
    }
    let hx = 0;
    if hinted == 1 && imp_hx_n == n {
        hx = 1;
    }
    imp_px_gok = 0;
    if hinted == 1 && imp_px_gn == n && imp_px_gid != 0 {
        imp_px_gok = 1;
    }
    imp_px_gn = 0;
    imp_hint_n = 0;
    imp_hx_n = 0;
    imp_kept_n = 0;
    imp_kept_used = 0;
    imp_kept_over = 0;
    imp_kept_num = wadd(imp_u(hdr, I_NUMBER), 1);
    if n > IMP_MAX_TX {
        return ImpErr.TxInvalid;
    }
    let skipping = 0;
    if imp_build == 1 && imp_b_skip == 1 {
        skipping = 1;
    }
    imp_b_cut = n;
    if imp_px_w > 0 && (imp_build == 0 || imp_px_bld == 1 || imp_wm_pend == 1 || imp_wm_cur != 0) && n >= imp_px_min && if_par_veto == 0 {
        imp_px_on = 1;
        // A persistent worker (imp_px_role) takes the block as handed:
        // whoever handed it (vpx_hand, imp_wm_hand) found it not hot with
        // its own imp_px_xone, which a worker's copy (from its fork, never
        // updated: imp_px_xnote runs where blocks commit) need not equal.
        // A worker that found it hot ran the whole block itself, published
        // no record, and the committer waited out each transaction.
        if imp_px_role == 0 && imp_px_hot(txs, n) != 0 {
            imp_px_on = 0;
            imp_px_nhot = wadd(imp_px_nhot, 1);
        }
    }
    if imp_pa_on == 1 {
        imp_pa_n = n;
        imp_px_on = 0;
        if imp_build == 0 && if_par_veto == 0 && imp_pa_g <= imp_pa_cap && n <= imp_pa_cap - imp_pa_g {
            imp_px_on = 2;
        }
    }
    tp_bat_begin(imp_block_writeback(imp_build, imp_b_defer, imp_px_on, imp_wb_tx, (imp_wm_cur | imp_wm_pend)));
    // plain secp256k1 senders are queued and recovered TL_SIGBATCH at a
    // time (imp_sq_resolve), before any later sender error is reported and
    // before execution, so errors keep their order
    let nb = imp_sigbatch();
    let qd = 0;
    if nb > 1 && skipping == 0 {
        qd = 1;
    }
    imp_sqn = 0;
    let sk = imp_skip_m();
    let sy = imp_sys_m();
    let nd = imp_px_need_m();
    let hb = imp_hint_m();
    let hxb = imp_hx_m();
    let sn0 = imp_now_us();
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        let t0 = wadd(pool_v(txs), k);
        store8(sk + k, 0);
        store8(sy + k, imp_is_system(dec_txl_leg(t0)));
        let s = IfRes.Ok;
        store8(nd + k, 0);
        let rec = hxb + k * HD_HX;
        let snd = imp_sender_at(k);
        if hinted == 1 && load8(hb + k * 21) == 0 {
            mem_copy(snd, hb + k * 21 + 1, 20);
            imp_hinted = wadd(imp_hinted, 1);
            imp_sn_hint = wadd(imp_sn_hint, 1);
            if hx == 0 {
                hd_hx_none(rec);
            }
        } else if imp_px_on != 0 && load8(sy + k) == 0 {
            store8(nd + k, 1);  // a worker recovers it
            imp_sn_px = wadd(imp_sn_px, 1);
            hd_hx_none(rec);
        } else {
            let pos = srq_n;
            if qd == 1 && imp_sqn < 256 {
                pos = srq_arm(snd);
            }
            s = IfRes(recover_sender(t0, snd));
            imp_sn_rec = wadd(imp_sn_rec, 1);
            srq_disarm();
            if qd == 1 && srq_n > pos && imp_sqn < 256 {
                imp_sq_k[imp_sqn] = k;
                imp_sq_p[imp_sqn] = pos;
                imp_sqn = imp_sqn + 1;
            }
            if s == IfRes.Ok {
                hd_hx_fill(t0, snd, rec, 0);
            } else {
                hd_hx_none(rec);
            }
        }
        if s != IfRes.Ok || imp_sqn >= nb {
            let qe1 = imp_sq_resolve();
            if qe1 != 0 {
                return qe1;
            }
        }
        if s == IfRes.Unavailable {
            return ImpErr.UnavSender;
        }
        if s != IfRes.Ok {
            if skipping == 0 {
                imp_bad_tx = k;
                return ImpErr.Sender;
            }
            imp_skip_tx(k);
        }
        k = k + 1;
    }
    let qe = imp_sq_resolve();
    if qe != 0 {
        return qe;
    }
    let sn1 = imp_now_us();
    imp_sn_us = wadd(imp_sn_us, wsub(sn1, sn0));
    hd_hx = imp_hx;
    hd_ftk_block(pool_v(txs), n, imp_senders_m(), imp_px_on);   // sets hd_hx_t0, hd_hx_n
    imp_sn_ftk = wadd(imp_sn_ftk, wsub(imp_now_us(), sn1));
    imp_st_mark(ST_SND);
    imp_exec_reached = 1;
    let pe = imp_pre_execution(blk);
    if pe != 0 {
        return pe;
    }
    let hf = imp_hf_at(imp_u(hdr, I_TIMESTAMP));
    let env = imp_block_env(hdr);
    // BLOCKHASH(number - 1): the parent hash the header names (checked
    // against the head by imp_header_parent when there is one).
    tp_bh_guard = 0;
    na_bh_nohist = 0;
    if imp_b_defer == 1 {
        na_bh_nohist = 1;
        tp_bh_guard = 1;
        if imp_b_preal != 0 {
            mem_copy(env + BE_PARENT_HASH, imp_b_preal, 32);
            tp_bh_guard = 0;
        }
    }
    tp_bh_hit = 0;
    let num = imp_u(hdr, I_NUMBER);
    if num > 0 && tp_bh_guard == 0 {
        if_bh_put(num - 1, env + BE_PARENT_HASH);
    }
    if_bh_miss = 0;
    // after a deferred root the parent's root was never computed
    let proot = imp_p_state_root;
    if imp_root_deferred == 1 || imp_b_defer == 1 {
        proot = 0;
    }
    if imp_st_begin(num, proot) != IfRes.Ok {
        return ImpErr.UnavState;
    }
    // apply_pre_execution_changes: from T14 the beneficiary of a block with
    // a consensus context must be its proposer's fee recipient, then from
    // T15 a boundary block's DKG outcome must match ValidatorConfigV2; both
    // read the parent state (node/dkg.tl) before any of the block's writes.
    if hf_at(hf, Hardfork.T14) {
        let bc = imp_benef_check(hdr, num);
        if bc != 0 {
            return bc;
        }
    }
    if hf_at(hf, Hardfork.T15) {
        let el = if_epoch_len;
        if el == 0 {
            el = 21600;
        }
        let xd = fld(inner, I_EXTRA);
        let xl = pool_l(xd);
        let d = dkg_boundary_check(num, el, pool_span(xd, xl), xl);
        if d == DkgRes.Reject {
            return ImpErr.DkgOutcome;
        }
        if d != DkgRes.Ok {
            return ImpErr.UnavState;
        }
        imp_dkg_checked = wadd(imp_dkg_checked, dkg_ran);
    }
    if exec_block_begin(env) != IfRes.Ok {
        return ImpErr.UnavExec;
    }
    let bl = imp_bloom_m();
    let i = 0;
    while i < 256 fuel 256 {
        store8(bl + i, 0);
        i = i + 1;
    }
    if (imp_rq == 1 && imp_build == 0) || (imp_build == 1 && imp_b_defer == 1) {
        imp_rq_on = 1;
        imp_rq_n = 0;
        imp_rq_cnt = 0;
    } else {
        if trie_begin() != IfRes.Ok {
            return ImpErr.UnavTrie;
        }
        imp_trie_open = 1;
    }
    imp_lanes_begin(hdr);
    if imp_px_on == 1 && imp_px_role != 0 {
        // a persistent worker (node/vpx.tl): its part of the block, on the
        // state its copy of the verifier's left it at; the caller drops
        // the open block
        imp_px_on = 0;
        if if_par_veto == 1 {
            return ImpErr.UnavPxw + 1;
        }
        imp_px_child(imp_px_role - 1, txs, n, env);
        return ImpErr.UnavPxw;
    }
    if imp_px_on == 1 && (if_par_veto == 1 || imp_px_start(txs, n, env) == 0) {
        imp_px_stop();
        imp_px_on = 0;
        let se = imp_px_senders(blk);
        if se != 0 {
            imp_exec_reached = 0;
            return se;
        }
    }
    imp_st_mark(ST_PRE);
    let xok = 0;
    if imp_build == 1 && imp_b_defer == 0 && imp_px_on == 0 && imp_rq_on == 0 && imp_wm_cur == 0 && imp_wm_pend == 0 && imp_wb_tx == 0 {
        xok = 1;                 // the plain build: xe may run admitted transactions
    }
    if imp_build == 0 && imp_px_on == 0 && imp_rq_on == 0 && imp_wm_cur == 0 && imp_wm_pend == 0 && imp_wb_tx == 0 {
        xok = 2;                 // the plain verify branch: a peer's block's leading hot run (TL_XE_VERIFY, src-tl/xe/xe_x3v.tl)
    }
    let kk = xe_block_begin(pool_v(txs), n, env, xok);   // the receipt's index (k less the skipped), after xe's hot segment's (TL_XE=3)
    let seen_sys = 0;
    let ran = 0;
    let lt0 = 0;
    let lw0 = wadd(imp_px_tw, imp_px_tm);
    if imp_px_on == 1 && imp_px_tim != 0 {
        if imp_px_shd == 3 {
            imp_px_waitall(n);
        }
        lt0 = imp_px_clkc();
    }
    k = xe_hot_skip();           // the block's leading transactions xe wrote already (verifying through xe; 0 elsewhere)
    let it = 0;
    while k < n && it < IMP_MAX_TX fuel IMP_MAX_TX {
        it = it + 1;
        let t = wadd(pool_v(txs), k);
        let s = 0;
        let mt = xe_owns(k) * 20;  // a non-system tx's imp_px_meta facts (xe's run: a payment, src-tl/xe)
        if skipping == 1 && imp_b_cut == n && ran > 0 && ((imp_b_maxtx > 0 && ran >= imp_b_maxtx) || (imp_b_deadline > 0 && (ran & 15) == 0 && imp_b_clock(k) >= imp_b_deadline)) {
            imp_b_cut = k;
        }
        if skipping == 1 && (k >= imp_b_cut || load8(sk + k) == 1) {
            if load8(sk + k) == 0 {
                store8(sk + k, 1);
                imp_n_skip = wadd(imp_n_skip, 1);
            }
            k = k + 1;
            continue;
        }
        if load8(sy + k) == 1 {
            if imp_build == 1 {
                if skipping == 1 {
                    imp_skip_tx(k);
                    k = k + 1;
                    continue;
                }
                imp_bad_tx = k;
                return ImpErr.SystemTx;
            }
            // validate_tx_pre_execution, then BlockSection: one system tx
            // at most, and nothing after it.
            let ve = imp_validate_system_tx(t, hdr);
            if ve != 0 {
                return ve;
            }
            if seen_sys == 1 {
                return ImpErr.SystemTx;
            }
            seen_sys = 1;
            imp_section = ImpSec.System;
            exec_par_sync();
            ve = imp_exec_system_tx(t);
            if ve != 0 {
                return ve;
            }
        } else {
            if mt == 0 && (imp_px_on != 2 || pool_k(t) != FieldKind.TxL) {
                mt = imp_px_meta(t, 1);  // else (codec.tl dec_lazy) imp_px_exec's
            }
            if (mt & 8) != 0 {
                if skipping == 1 {
                    if imp_px_on == 1 {
                        imp_px_drop(k);
                    }
                    imp_skip_tx(k);
                    k = k + 1;
                    continue;
                }
                imp_bad_tx = k;
                return ImpErr.SubblockTx;
            }
            if seen_sys == 1 {
                return ImpErr.SystemTx;
            }
            // a block's tx whose gas limit no longer fits the gas the block
            // has left (its gas limit less the gas used so far) makes the
            // block invalid, whatever gas it then uses (imp_tx_gas_fits)
            if skipping == 0 && imp_tx_gas_fits(t, imp_u(hdr, I_GAS_LIMIT), imp_gas_sum) == 0 {
                imp_bad_tx = k;
                return ImpErr.TxGasLimit;
            }
            // building: a tx whose gas limit no longer fits the gas the
            // block has left (its non-shared gas, and the general gas for a
            // non-payment tx) ends the block, as reth's builder checks the
            // gas used so far plus the tx's limit; the rest stay for a later
            // block. The proposer selects past the limit on gas limits alone.
            if skipping == 1 && (imp_tx_gaslim(t) > imp_nonshared_left || ((mt & 4) == 0 && imp_tx_gaslim(t) > imp_nonpay_left)) {
                imp_b_cut = k;
                store8(sk + k, 1);
                imp_n_skip = wadd(imp_n_skip, 1);
                k = k + 1;
                continue;
            }
            if imp_px_on != 0 {
                s = imp_px_exec(k, t, env);
                if (imp_px_mt & 8) != 0 {
                    imp_bad_tx = k;
                    return ImpErr.SubblockTx;
                }
                mt = mt | imp_px_mt;
            } else {
                s = xe_run_tx(k, t, env);         // src-tl/xe: XE_PASS unless the xe kernel ran it
                if s == XE_PASS {
                    s = exec_tx(t, imp_sender_at(k), env);
                    xe_after(k, s);
                }
            }
            ran = wadd(ran, 1);
        }
        if s == IfRes.Unavailable {
            return ImpErr.UnavExec;
        }
        if s != IfRes.Ok {
            if skipping == 1 {
                imp_skip_tx(k);
                k = k + 1;
                continue;
            }
            imp_bad_tx = k;
            return ImpErr.TxInvalid;
        }
        if load8(sy + k) == 0 {
            imp_lanes_tx((mt >> 2) & 1, if_gas_used);
        }
        imp_gas_sum = wadd(imp_gas_sum, if_gas_used);
        let rt0 = 0;
        if lt0 != 0 {
            rt0 = imp_px_us();
        }
        let e = imp_receipt_put(t, kk, imp_gas_sum);
        if rt0 != 0 {
            imp_px_trc = wsub(wadd(imp_px_trc, imp_px_us()), rt0);
        }
        if e != 0 {
            return e;
        }
        if imp_keep == 1 {
            imp_keep_tx(wsub(wadd(k, xe_hot_base()), xe_hot_skip()));
        }
        kk = wadd(kk, 1);
        k = k + 1;
    }
    if lt0 != 0 {
        imp_px_ts = wsub(wsub(wadd(imp_px_ts, imp_px_clkc()), lt0), wsub(wadd(imp_px_tw, imp_px_tm), lw0));
    }
    imp_px_xnote(txs, n);
    imp_st_mark(ST_EXEC);
    let le = imp_lanes_end(hf, seen_sys);
    if le != 0 {
        return le;
    }
    let xf = fld(inner, I_EXTRA);
    if_extra = pool_o(xf);
    if_extra_len = pool_l(xf);
    exec_par_sync();
    xe_leave();                  // xe's pending writes into the node state, exec's cache dropped
    if exec_block_end(env) != IfRes.Ok {
        return ImpErr.UnavExec;
    }
    if if_bh_miss == 1 || tp_bh_hit == 1 {
        tp_bh_guard = 0;
        return ImpErr.UnavExec;           // BLOCKHASH of a block the ring lacks
    }
    imp_exec_reached = 2;
    let r0 = 0;
    if imp_px_on == 1 {
        r0 = imp_now_us();
    }
    imp_st_mark(ST_END);
    if imp_build == 1 && imp_b_defer == 1 {
        imp_b_gas = imp_gas_sum;
        imp_trie_open = 0;
        tp_bh_guard = 0;
        mem_copy(imp_b_rroot, imp_empty_root, 32);
        mem_copy(imp_root, imp_empty_root, 32);
        imp_b_root_us = 0;
        return 0;
    }
    if imp_build == 1 {
        imp_b_gas = imp_gas_sum;
        imp_trie_open = 0;
        let ru = imp_root_t0();
        // the state's close first (disk3: r3's workers root it while this
        // thread hashes the receipts trie; a no-op elsewhere)
        state_root_pre();
        // the receipts root: xe's ordered trie over the open trie's entries
        // (xe/xe_pipe.tl xe_rroot), else (no xe, or not keys 0..n-1) mpt's
        if xe_rroot(imp_b_rroot_m()) == 0 {
            if trie_root(imp_b_rroot_m()) != IfRes.Ok {
                return ImpErr.UnavTrie;
            }
        }
        if imp_st_root(imp_root_m()) != IfRes.Ok {
            return ImpErr.UnavStateRoot;
        }
        imp_b_root_us = imp_root_took(ru);
        if r0 != 0 {
            imp_px_troot = wsub(wadd(imp_px_troot, imp_now_us()), r0);
        }
        return 0;
    }
    if imp_gas_sum != imp_u(hdr, I_GAS_USED) {
        return ImpErr.GasSum;
    }
    if imp_rq_on == 0 {
        imp_trie_open = 0;
        // the state's close first when this block's root is taken (as in
        // build mode above)
        if imp_root_every <= 1 || imp_u(hdr, I_NUMBER) % imp_root_every == 0 {
            state_root_pre();
        }
        if trie_root(imp_root_m()) != IfRes.Ok {
            return ImpErr.UnavTrie;
        }
        if mem_eq(imp_root_m(), pool_span(fld(inner, I_RECEIPTS_ROOT), 32), 32) == 0 {
            return ImpErr.ReceiptsRoot;
        }
        if mem_eq(bl, pool_span(fld(inner, I_BLOOM), 256), 256) == 0 {
            return ImpErr.Bloom;
        }
    }
    if imp_root_every > 1 && imp_u(hdr, I_NUMBER) % imp_root_every != 0 {
        imp_root_deferred = 1;
        imp_exec_reached = 3;
        return 0;
    }
    imp_root_deferred = 0;
    imp_st_mark(ST_RROOT);
    if imp_st_root(imp_root_m()) != IfRes.Ok {
        return ImpErr.UnavStateRoot;
    }
    if r0 != 0 {
        imp_px_troot = wsub(wadd(imp_px_troot, imp_now_us()), r0);
    }
    imp_st_mark(ST_SROOT);
    if mem_eq(imp_root_m(), pool_span(fld(inner, I_STATE_ROOT), 32), 32) == 0 {
        return ImpErr.StateRoot;
    }
    imp_exec_reached = 3;
    return 0;
}


// ---- genesis ----------------------------------------------------------------
// reth does not validate block 0: it builds it from the chainspec's genesis
// (crates/chainspec/src/genesis/{presto,moderato}.json). imp_genesis checks a
// decoded block 0 against that: the pinned genesis hash of the chain, the
// genesis.json header fields (G line), an empty body, and the state root of
// the genesis alloc (A/S lines after B 0), computed through the trie hooks.
var imp_g_have: u64;      // a G line was read
var imp_g_nonce: u64;     // 8
unitless imp_g_nonce "the address of the genesis header's 8-byte proof-of-work nonce field, not an account nonce";
var imp_g_ts: Timestamp;
var imp_g_gl: u64;
var imp_g_bf: u64;
var imp_g_extra: u64;     // arena
var imp_g_extra_len: Len;
var imp_g_mix: u64;       // 32
var imp_g_cb: u64;        // 20 (32)
const IMP_G_ACCTS = 1048576;      // synthetic genesis allocs too (scripts/node-replay/synth.sh)
const IMP_G_SLOTS = 1048576;
var imp_g_acct: u64;      // per account: addr 32 | bal 32 | codehash 32 | nonce 8 | first slot 8 | slots 8
var imp_g_slot: u64;      // per slot: key 32 | value 32
@capacity(IMP_G_ACCTS, fatal) var imp_g_na: u64;
@capacity(IMP_G_SLOTS, fatal) var imp_g_ns: u64;
const IMP_GA = 120;
var imp_genesis_root: StateRoot; // 32: computed alloc root
var imp_genesis_root_ok: u64; // 1 when the alloc root matched the header
unitless imp_genesis_root_ok "a 0/1 flag: the alloc root matched the header, not a root";

const IMP_G_ACCT_BYTES = 125829120;   // IMP_G_ACCTS * IMP_GA
const IMP_G_SLOT_BYTES = 67108864;    // IMP_G_SLOTS * 64

@total fn imp_g_alloc() -> u64 {
    if imp_g_acct == 0 {
        imp_g_nonce = nd_alloc(8);
        imp_g_extra = nd_alloc(65536);
        imp_g_mix = nd_alloc(32);
        imp_g_cb = nd_alloc(32);
        imp_g_acct = nd_alloc(IMP_G_ACCT_BYTES);
        imp_g_slot = nd_alloc(IMP_G_SLOT_BYTES);
        imp_genesis_root = nd_alloc(32);
    }
    return 0;
}

// imp_g_alloc's buffers (span globals; these halt before it ran).
@halts("unreviewed") @span(return, 8) fn imp_g_nonce_m() -> u64 { if imp_g_nonce == 0 { exit(95); } return imp_g_nonce; }
@halts("unreviewed") @span(return, 65536) fn imp_g_extra_m() -> u64 { if imp_g_extra == 0 { exit(95); } return imp_g_extra; }
@halts("unreviewed") @span(return, 32) fn imp_g_mix_m() -> u64 { if imp_g_mix == 0 { exit(95); } return imp_g_mix; }
@halts("unreviewed") @span(return, 32) fn imp_g_cb_m() -> u64 { if imp_g_cb == 0 { exit(95); } return imp_g_cb; }
@halts("unreviewed") @span(return, IMP_G_ACCT_BYTES) fn imp_g_acct_m() -> u64 { if imp_g_acct == 0 { exit(95); } return imp_g_acct; }
@halts("unreviewed") @span(return, IMP_G_SLOT_BYTES) fn imp_g_slot_m() -> u64 { if imp_g_slot == 0 { exit(95); } return imp_g_slot; }
@halts("unreviewed") @span(return, 32) fn imp_g_root_m() -> u64 { if imp_genesis_root == 0 { exit(95); } return imp_genesis_root; }
@halts("unreviewed") @span(return, 32) fn imp_p_sroot_m() -> u64 { if imp_p_state_root == 0 { exit(95); } return imp_p_state_root; }

@total fn imp_genesis_header(nonce8: u64, ts: Timestamp, gl: Gas, bf: u64, extra: u64, extra_len: Len, mix32: u64, cb20: u64) -> u64 {
    imp_g_alloc();
    imp_g_have = 1;
    mem_copy(imp_g_nonce, nonce8, 8);
    imp_g_ts = ts;
    imp_g_gl = gl;
    imp_g_bf = bf;
    mem_copy(imp_g_extra, extra, extra_len);
    imp_g_extra_len = extra_len;
    mem_copy(imp_g_mix, mix32, 32);
    mem_copy(imp_g_cb, cb20, 20);
    return 0;
}

@total fn imp_genesis_reset() -> u64 {
    imp_g_alloc();
    imp_g_na = 0;
    imp_g_ns = 0;
    return 0;
}

// One alloc account (balance 32 bytes big-endian, code bytes).
@halts("unreviewed") fn imp_genesis_account(addr20: u64, bal32: u64, nonce: Nonce, code: u64, code_len: Len) -> u64 {
    imp_g_alloc();
    if imp_g_na == IMP_G_ACCTS {
        exit(77);
    }
    let na = imp_g_na;
    if na >= IMP_G_ACCTS {
        exit(77);
    }
    let r = imp_g_acct_m() + na * IMP_GA;
    imp_g_na = na + 1;
    mem_copy(r, addr20, 20);
    mem_copy(r + 32, bal32, 32);
    keccak256(code, code_len, r + 64);
    store64(r + 96, nonce);
    store64(r + 104, imp_g_ns);
    store64(r + 112, 0);
    return 0;
}

// One storage slot of the last account read (its A line came first).
@halts("unreviewed") @span(addr20, 20) fn imp_genesis_slot(addr20: u64, key32: u64, val32: u64) -> u64 {
    if imp_g_na == 0 || imp_g_ns == IMP_G_SLOTS {
        exit(78);
    }
    let na = imp_g_na;
    let ns = imp_g_ns;
    if na == 0 || na > IMP_G_ACCTS || ns >= IMP_G_SLOTS {
        exit(78);
    }
    let r = imp_g_acct_m() + (na - 1) * IMP_GA;
    if mem_eq(r, addr20, 20) == 0 {
        exit(79);
    }
    let sl = imp_g_slot_m() + ns * 64;
    mem_copy(sl, key32, 32);
    mem_copy(sl + 32, val32, 32);
    imp_g_ns = ns + 1;
    store64(r + 112, wadd(load64(r + 112), 1));
    return 0;
}

// Leading zero bytes of a 32-byte word dropped (an RLP integer's bytes).
@total @span(a, 32) fn imp_trim32(a: u64) -> u64 {
    let i = 0;
    while i < 32 && load8(a + i) == 0 fuel 32 {
        i = i + 1;
    }
    return i;
}

// The 32-byte big-endian word at a as an RLP integer string (enc_str of
// its bytes after the leading zeros).
@total @span(a, 32) fn imp_enc_word(a: u64) -> u64 {
    let z = 0;
    while z < 32 && load8(a + z) == 0 fuel 32 {
        z = z + 1;
    }
    let n = 32 - z;
    if n == 1 && load8(a + 31) < 0x80 {
        if fault_now() == 1 {
            enc_byte(0x81);
        }
        return enc_byte(load8(a + 31));
    }
    enc_hdr(0x80, n);
    let i = z;
    while i < 32 fuel 32 {
        enc_byte(load8(a + i));
        i = i + 1;
    }
    return 0;
}

// The state root of the alloc read since imp_genesis_reset into out32:
// secure trie keccak(address) -> rlp([nonce, balance, storage root, code
// hash]), storage tries keccak(slot) -> rlp(value), zero values skipped.
@halts("unreviewed") @span(out32, 32) fn imp_genesis_state_root(out32: u64) -> u64 {
    let s = trie_begin();
    if s != IfRes.Ok {
        return s;
    }
    let ga = imp_g_acct_m();
    let gs = imp_g_slot_m();
    let t = imp_tmp_m();
    let root = imp_root_m();
    let na = imp_g_na;
    if na > IMP_G_ACCTS {
        rt_fatal(97);
        return ImpErr.UnavTrie;
    }
    let a = 0;
    while a < na fuel IMP_G_ACCTS {
        let r = ga + a * IMP_GA;
        let first = load64(r + 104);
        let cnt = load64(r + 112);
        if first > IMP_G_SLOTS || cnt > IMP_G_SLOTS - first {
            rt_fatal(97);        // imp_genesis_slot keeps first + cnt <= imp_g_ns
            return ImpErr.UnavTrie;
        }
        mem_copy(root, imp_er_m(), 32);
        if cnt > 0 {
            trie_begin();
            let puts = 0;
            let k = 0;
            while k < cnt fuel IMP_G_SLOTS {
                let idx = first + k;
                if idx >= IMP_G_SLOTS {
                    rt_fatal(97);
                    return ImpErr.UnavTrie;
                }
                let sl = gs + idx * 64;
                let z = imp_trim32(sl + 32);
                if z < 32 {
                    keccak256(sl, 32, t);
                    enc_init();
                    imp_enc_word(sl + 32);
                    let el = wp;
                    trie_put(t, 32, enc_at(0, el), el);
                    puts = wadd(puts, 1);
                }
                k = k + 1;
            }
            trie_root(root);
            if puts == 0 {
                mem_copy(root, imp_er_m(), 32);
            }
        }
        enc_init();
        let l = enc_list_begin();
        enc_u64(load64(r + 96));
        imp_enc_word(r + 32);
        enc_str(root, 32);
        enc_str(r + 64, 32);
        enc_list_end(l);
        keccak256(r, 20, t);
        let al = wp;
        trie_put(t, 32, enc_at(0, al), al);
        a = a + 1;
    }
    return trie_root(out32);
}

// Pinned genesis hashes (block 0 of each public chain, as eth_getBlockByNumber
// returns them and as reth's chainspec seals them).
var imp_gh_presto: [u8; 64] = "49d7ec7085e77bf5a403d0fcb4cfc42a4084a89dfff60477579c5e09c9e03c54";
var imp_gh_moderato: [u8; 64] = "ba49153e6f3996a340f3fe3d69e7c0826b717ae672cb115cf0527cada0b78e9e";

@total @span(h, 32) fn imp_gh_eq(h: u64, chain: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = hex_val(imp_gh_presto[2 * i]) * 16 + hex_val(imp_gh_presto[2 * i + 1]);
        if chain == 42431 {
            b = hex_val(imp_gh_moderato[2 * i]) * 16 + hex_val(imp_gh_moderato[2 * i + 1]);
        }
        if load8(h + i) != b {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Block 0 (already sealed into imp_hash) against the chain's genesis. 0, or
// ImpErr.Genesis (hash, header or body) / ImpErr.GenesisState (alloc root); with no
// A lines the state root is not checked (imp_genesis_root_ok stays 0).
@total fn imp_genesis(blk: u64) -> u64 {
    imp_g_alloc();
    imp_genesis_root_ok = 0;
    let hdr = fld(blk, 0);
    let inner = imp_inner(hdr);
    if imp_u(hdr, I_NUMBER) != 0 || imp_zero(pool_span(fld(inner, I_PARENT), 32), 32) == 0 {
        return ImpErr.Genesis;
    }
    if (imp_chain == 4217 || imp_chain == 42431) && imp_gh_eq(bufaddr(imp_hash), imp_chain) == 0 {
        return ImpErr.Genesis;
    }
    if imp_g_have == 1 {
        if mem_eq(pool_span(fld(inner, I_NONCE), 8), imp_g_nonce_m(), 8) == 0 {
            return ImpErr.Genesis;
        }
        if imp_u(hdr, I_TIMESTAMP) != imp_g_ts || imp_u(hdr, I_GAS_LIMIT) != imp_g_gl {
            return ImpErr.Genesis;
        }
        if imp_has(hdr, I_BASE_FEE) == 0 || imp_u(hdr, I_BASE_FEE) != imp_g_bf {
            return ImpErr.Genesis;
        }
        let ex = fld(inner, I_EXTRA);
        let el = pool_l(ex);
        if el != imp_g_extra_len || el > 65536 || mem_eq(pool_span(ex, el), imp_g_extra_m(), el) == 0 {
            return ImpErr.Genesis;
        }
        if mem_eq(pool_span(fld(inner, I_MIX), 32), imp_g_mix_m(), 32) == 0 {
            return ImpErr.Genesis;
        }
        if mem_eq(pool_span(fld(inner, I_BENEFICIARY), 20), imp_g_cb_m(), 20) == 0 {
            return ImpErr.Genesis;
        }
    }
    // Empty body and the roots of empty lists; no gas used, empty bloom.
    if pool_l(fld(blk, B_TXS)) != 0 || pool_l(fld(blk, B_OMMERS)) != 0 {
        return ImpErr.Genesis;
    }
    if imp_u(hdr, I_GAS_USED) != 0 || imp_zero(pool_span(fld(inner, I_BLOOM), 256), 256) == 0 {
        return ImpErr.Genesis;
    }
    if mem_eq(pool_span(fld(inner, I_OMMERS), 32), imp_eo_m(), 32) == 0 {
        return ImpErr.Genesis;
    }
    if mem_eq(pool_span(fld(inner, I_TX_ROOT), 32), imp_er_m(), 32) == 0 {
        return ImpErr.Genesis;
    }
    if mem_eq(pool_span(fld(inner, I_RECEIPTS_ROOT), 32), imp_er_m(), 32) == 0 {
        return ImpErr.Genesis;
    }
    if imp_g_na > 0 {
        let gr = imp_g_root_m();
        if imp_genesis_state_root(gr) != IfRes.Ok {
            return ImpErr.UnavTrie;
        }
        if mem_eq(gr, pool_span(fld(inner, I_STATE_ROOT), 32), 32) == 0 {
            return ImpErr.GenesisState;
        }
        imp_genesis_root_ok = 1;
    }
    return 0;
}


// Makes the block (already sealed into imp_hash) the parent of the next.
@total fn imp_advance(blk: u64) -> u64 {
    let hdr = fld(blk, 0);
    imp_have_parent = 1;
    mem_copy(imp_p_hash, bufaddr(imp_hash), 32);
    if imp_b_defer == 0 {
        if_bh_put(imp_u(hdr, I_NUMBER), bufaddr(imp_hash));
    }
    mem_copy(imp_p_sroot_m(), pool_span(fld(imp_inner(hdr), I_STATE_ROOT), 32), 32);
    imp_p_number = imp_u(hdr, I_NUMBER);
    imp_p_ms = imp_ms(hdr);
    imp_p_gas_limit = imp_u(hdr, I_GAS_LIMIT);
    imp_p_gas_used = imp_u(hdr, I_GAS_USED);
    imp_p_base_fee = imp_u(hdr, I_BASE_FEE);
    imp_p_excess = imp_u(hdr, I_EXCESS_BLOB);
    imp_p_blob_used = imp_u(hdr, I_BLOB_USED);
    return 0;
}

// The general (non-payment) gas limit of a block of fork f, gas limit gl and
// shared gas limit shared: the chainspec's override (V g), else T1's fixed
// 30M, else half what the shared part leaves (tempo-chainspec
// general_gas_limit_at).
@total fn imp_general_gas(f: Hardfork, gl: Gas, shared: Gas) -> Gas {
    if imp_cfg_ggl != 0 {
        return imp_cfg_ggl;
    }
    if hf_at(f, Hardfork.T1) {
        return T1_GENERAL_GAS;
    }
    if shared > gl {
        return 0;
    }
    return (gl - shared) / 2;
}

// V g <gas> (imp_v_line's first step): 1 if read
@effect(vline) @total fn imp_v_gas() -> u64 {
    skip_sp();
    let p = ip;
    if in_len <= IN_CAP && p < in_len && inb[p] == 'g' {
        ip = p + 1;
        imp_cfg_ggl = get_dec();
        return 1;
    }
    return 0;
}


// ---- critical-path tracer (TL_CRIT=1, read at imp_init) ---------------------
// Every process of a replay (the committer, the TL_PARX workers, the root
// verifier, its helpers and the receipts verifier) appends state changes to
// its own slot of one shared map: 16 bytes each, the CLOCK_MONOTONIC time in
// ns, then (arg << 8) | kind. Kinds 1-31 are work, CR_SPIN / CR_SLEEP /
// CR_BLOCK are waits (polling with sched_yield, nanosleep or futex, a pipe
// read or write) on the process whose slot is arg, 59-62 are markers that
// change no state. cr_report (the follower's root_eof, once every process
// ended) walks back from the last root checked: through a work state it
// adds the state's time to the critical path, through a wait it moves to the
// process waited on at the same moment. It prints "crit" lines (each
// process's work, spin, sleep and blocked time; the waits between processes;
// the path by process and state; each block's critical stage) and writes the
// events and the per-block verdicts to tl-crit.bin. Off, an event is one
// load and a branch.
const CR_SLOTS = 64;
const CR_SZ = 8388608;        // per process: 524,284 events
const CR_HDR = 64;            // slot header: event count
const CR_WORK = 31;           // kinds 1-31: work
const CR_SPIN = 40;           // waits: arg is the slot waited on
const CR_SLEEP = 41;
const CR_BLOCK = 42;
const CR_YSTART = 59;         // markers
const CR_BDONE = 60;          // committer: block arg shipped
const CR_VDONE = 61;          // verifier: block arg checked
const CR_WIN = 62;            // committer: window arg dispatched
const CR_END = 63;            // the process is done
// committer stages: 1 + node/import.tl's ST_ index (io, dec, hdr, body, snd,
// pre, exec, end, rroot, sroot, commit, snap), then:
const CR_DISP = 13;           // window dispatch (yf_window, pax_start)
const CR_LOCAL = 15;          // a transaction run by the committer itself
const CR_SHIP = 16;           // ta_ship: records into the verifier's buffer
const CR_WEXEC = 20;          // a worker's window
const CR_WAPPLY = 21;         // a worker applying the committer's log
const CR_VWORK = 24;          // the root verifier's or a helper's block
const CR_RWORK = 25;          // the receipts verifier's block
const CR_VAPPLY = 26;         // root process: the block's records into its tables
const CR_VPHS = 27;           // root process: phase S (storage tries)
const CR_VPHA1 = 28;          // root process: phase A, the part that needs nobody
const CR_VPHA2 = 29;          // root process: phase A after the barrier
const CR_VCHECK = 30;         // the verifier: a block's root against its header
const CR_VROOT = 31;          // the verifier alone (D 0 1): the whole root
const CR_WSLOT = 1;           // workers: slots 1-31
const CR_VSLOT = 32;          // the root verifier; helpers 33-47
const CR_RSLOT = 48;          // the receipts verifier
const CR_SEQ = 1099511627776; // a root event's argument: 1 << 40 | the block's place in the run (from 1), else its number
const CR_MAPSZ = 536870912;   // CR_SLOTS * CR_SZ
const CR_EVMAX = 524284;      // (CR_SZ - CR_HDR) / 16 events a slot
const CR_TBN = 5760;          // cr_tb's words
const CR_TBSZ = 46080;        // 8 * CR_TBN
var cr_on: u64;
var cr_map: u64;              // the trace map (a span global: nd_mmap_shared(CR_MAPSZ), shared with the forked processes)
var cr_me: u64;               // this process's slot + 1 (0: not traced)
var cr_cur: u64;              // this process's state
var cr_carg: u64;             // its argument (a wait's slot)
var cr_res: u64;              // the work state a wait interrupted
var cr_ts: [u8; 16];
var cr_k: [u8; 16] = "TL_CRIT=";
var cr_slow: u64;
var cr_sl: [u8; 16];
var cr_hk: [u8; 16] = "TL_TA_HOLD=";
// TL_TA_HOLD=1 (diagnostic): store/trie_async.tl's executor writes only
// when its buffer is full or at ta_finish, so the verifiers run on what was
// held at their own pace: the root pipeline's capacity apart from the
// committer's (the tracer's verifier work after the committer's last block)
var ta_hold: u64;

@total fn cr_now() -> u64 {
    let t = bufaddr(cr_ts);
    syscall6(228, 1, t, 0, 0, 0, 0);
    return wadd(wmul(load64(t), 1000000000), load64(t + 8));
}

@halts("unreviewed") @span(return, CR_MAPSZ) fn cr_map_m() -> u64 {
    if cr_map == 0 { exit(95); }
    return cr_map;
}
// Slot s's event count word.
@halts("unreviewed") @span(return, 8) fn cr_cnt_p(s: u64) -> u64 {
    let m = cr_map_m();
    if s >= CR_SLOTS { exit(95); }
    let o = s * CR_SZ;
    if o >= CR_MAPSZ || CR_MAPSZ - o < 8 { exit(95); }
    return m + o;
}
// Event i of slot s: its time, then arg << 8 | kind.
@halts("unreviewed") @span(return, 16) fn cr_evp(s: u64, i: u64) -> u64 {
    let m = cr_map_m();
    if s >= CR_SLOTS || i >= CR_EVMAX { exit(95); }
    let o = s * CR_SZ + CR_HDR + 16 * i;
    if o >= CR_MAPSZ || CR_MAPSZ - o < 16 { exit(95); }
    return m + o;
}

fn cr_init(on: u64) -> u64 {
    if cr_map != 0 {
        return 0;
    }
    cr_on = 0;
    if on == 0 {
        return 0;
    }
    // MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, before any fork (halts when it fails)
    cr_map = nd_mmap_shared(CR_MAPSZ);
    nd_pool_note(cr_map, CR_MAPSZ, ND_P_CR_MAP);
    cr_me = 1;
    cr_cur = 0;
    cr_on = 1;
    if on == 2 {
        cr_slow = 1;
    }
    return 0;
}

// The tracer's canary (TL_CRIT=2): the root verifier sleeps 2 ms a block
// (in its root's state), so the report must name it the critical stage.
@total fn cr_slowdown() -> u64 {
    if cr_slow == 0 || cr_me == 0 {
        return 0;
    }
    let t = bufaddr(cr_sl);
    store64(t, 0);
    store64(t + 8, 2000000);
    syscall6(35, t, 0, 0, 0, 0, 0);
    return 0;
}

// A forked process takes slot s (0 and past CR_SLOTS: untraced).
@total fn cr_self(s: u64) -> u64 {
    if cr_on == 0 {
        return 0;
    }
    cr_me = 0;
    cr_cur = 0;
    if s == 0 || s >= CR_SLOTS {
        return 0;
    }
    cr_me = s + 1;
    store64(cr_cnt_p(s), 0);
    return 0;
}

// Appends event (kind, arg) to this process's slot, while it has room.
@total fn cr_put(kind: u64, arg: u64) -> u64 {
    let s = cr_me;
    if s == 0 || s > CR_SLOTS {
        return 0;
    }
    let c = cr_cnt_p(s - 1);
    let n = load64(c);
    if n >= CR_EVMAX {
        return 0;
    }
    let p = cr_evp(s - 1, n);
    store64(p, cr_now());
    store64(p + 8, (arg << 8) | kind);
    store64(c, n + 1);
    return 0;
}

// Enters state kind (a wait: on slot arg); the previous state.
@total fn cr_ev(kind: u64, arg: u64) -> u64 {
    if cr_on == 0 || cr_me == 0 {
        return 0;
    }
    let prev = cr_cur;
    if kind == prev && (kind <= CR_WORK || arg == cr_carg) {
        return prev;
    }
    cr_put(kind, arg);
    cr_cur = kind;
    cr_carg = arg;
    return prev;
}

// A wait of kind k (CR_SPIN, CR_SLEEP, CR_BLOCK) on slot to; cr_resume
// returns to the work it interrupted.
@total fn cr_wk(k: u64, to: u64) -> u64 {
    if cr_on == 0 || cr_me == 0 {
        return 0;
    }
    if cr_cur <= CR_WORK {
        cr_res = cr_cur;
    }
    cr_ev(k, to);
    return 0;
}

// exec/par_ahead.tl pax_nap's look i: a spin, from the 64th a sleep
@total fn cr_nap(i: u64, to: u64) -> u64 {
    if i >= 64 {
        return cr_wk(CR_SLEEP, to);
    }
    return cr_wk(CR_SPIN, to);
}

@total fn cr_resume() -> u64 {
    if cr_on == 0 || cr_me == 0 {
        return 0;
    }
    if cr_cur >= CR_SPIN && cr_cur <= CR_BLOCK && cr_res != 0 {
        cr_ev(cr_res, 0);
    }
    return 0;
}

// Back to state kind after a wait (work states only; 0: nothing).
@total fn cr_back(kind: u64) -> u64 {
    if kind == 0 || kind > CR_WORK {
        return 0;
    }
    return cr_ev(kind, 0);
}

@total fn cr_mark(kind: u64, arg: u64) -> u64 {
    if cr_on == 0 || cr_me == 0 {
        return 0;
    }
    cr_put(kind, arg);
    return 0;
}

// The class of slot s: 0 committer, 1 worker, 2 verifier, 3 helper, 4 receipts.
@total fn cr_class(s: u64) -> u64 {
    if s == 0 {
        return 0;
    }
    if s < CR_VSLOT {
        return 1;
    }
    if s == CR_VSLOT {
        return 2;
    }
    if s < CR_RSLOT {
        return 3;
    }
    return 4;
}

var cr_cls: [u8; 64] = " committer worker verifier helper receipts";
var cr_knm: [u8; 512] = " - io dec hdr body snd pre exec end rroot sroot commit snap disp - local ship - - - wexec wapply - - vwork rwork vapply vphs vpha1 vpha2 vcheck vroot - - - - - - - - spin sleep blocked";

// Word i (from 0) of the space-separated list in the n bytes at s (each
// word follows a space; a NUL ends the list): '?' when it has no word i.
@total @span(s, n) fn cr_word(s: u64, n: u64, i: u64) -> u64 {
    if n > 512 || i >= 64 {
        put('?');
        return 0;
    }
    let q = 0;
    let k = 0;                   // spaces seen
    while q < n fuel 512 {
        let c = load8(s + q);
        if c == 0 {
            break;
        }
        if c == ' ' {
            if k > i {
                break;
            }
            k = k + 1;
        } else if k == i + 1 {
            put(c);
        }
        q = q + 1;
    }
    if k <= i {
        put('?');
    }
    return 0;
}

@total fn cr_lbl(c: u64, kind: u64) -> u64 {
    cr_word(bufaddr(cr_cls), 64, c);
    put('.');
    if kind <= CR_BLOCK {
        cr_word(bufaddr(cr_knm), 512, kind);
    } else {
        put_num(kind);
    }
    return 0;
}

@total fn cr_ms(ns: u64) -> u64 {
    put_num(ns / 1000000);
    return 0;
}

// Slot s's events (at most CR_EVMAX; 0 past CR_SLOTS) and event i's time,
// kind and argument.
@total fn cr_n(s: u64) -> u64 {
    if s >= CR_SLOTS {
        return 0;
    }
    let n = load64(cr_cnt_p(s));
    if n > CR_EVMAX {
        return CR_EVMAX;
    }
    return n;
}
@total fn cr_t(s: u64, i: u64) -> u64 {
    return load64(cr_evp(s, i));
}
@total fn cr_kd(s: u64, i: u64) -> u64 {
    let p = cr_evp(s, i);
    return load64(p + 8) & 255;
}
@total fn cr_ag(s: u64, i: u64) -> u64 {
    let p = cr_evp(s, i);
    return load64(p + 8) >> 8;
}

var cr_fn: [u8; 16] = "tl-crit.bin";
var cr_txt: [u8; 128] = " crit path_ms= wall_ms= blocks= path blocks waits proc= work_ms= spin_ms= sleep_ms= blocked_ms= events= -> stop_ms= stop_slot=";

@total fn cr_s(i: u64) -> u64 {
    return cr_word(bufaddr(cr_txt), 128, i);
}
var cr_mg: [u8; 16] = "TLCRIT01";

// cr_report's tables: bt, the time and verdict of block j of the
// committer's markers (4 words per block: number, time, critical state,
// its share), and pb, per block its path time per class x state (320 words).
var cr_nb: u64;
var cr_tsl: u64;              // the slot the walk ended in
var cr_tb: u64;               // the report's tables (a span global: rt_mmap(CR_TBSZ)): words 0-4095 time per slot x state, 4096 path per class x state, 4608 this block's path, 5120 blocks by critical state, 5632 waits per class pair, 5696 the walk's place per slot

@halts("unreviewed") @span(return, CR_TBSZ) fn cr_tb_m() -> u64 {
    if cr_tb == 0 { exit(95); }
    return cr_tb;
}
// Word o + i of cr_tb (halts past CR_TBN).
@halts("unreviewed") fn cr_tbi(o: u64, i: u64) -> u64 {
    let x = wadd(o, i);
    if x >= CR_TBN { exit(95); }
    return x;
}
@total fn cr_get(o: u64, i: u64) -> u64 {
    let x = cr_tbi(o, i);
    return load64(cr_tb_m() + 8 * x);
}
@total fn cr_set(o: u64, i: u64, v: u64) -> u64 {
    let x = cr_tbi(o, i);
    store64(cr_tb_m() + 8 * x, v);
    return 0;
}
@total fn cr_add(o: u64, i: u64, v: u64) -> u64 {
    let x = cr_tbi(o, i);
    let m = cr_tb_m();
    store64(m + 8 * x, wadd(load64(m + 8 * x), v));
    return 0;
}
// The word at byte o of the n bytes at p (halts past them).
@halts("unreviewed") @span(p, n) fn cr_ld(p: u64, n: u64, o: u64) -> u64 {
    if o >= n || n - o < 8 { exit(95); }
    return load64(p + o);
}
@halts("unreviewed") @span(p, n) fn cr_st(p: u64, n: u64, o: u64, v: u64) -> u64 {
    if o >= n || n - o < 8 { exit(95); }
    store64(p + o, v);
    return 0;
}

// Block j's critical state: the class x state with the most of its path.
@total @span(bt, btn, pb, pbn) fn cr_bverdict(bt: u64, btn: u64, pb: u64, pbn: u64, j: u64) -> u64 {
    let best = 0;
    let bv = 0;
    let all = 0;
    let i = 0;
    let q = wmul(2560, j);
    while i < 320 fuel 320 {
        let v = cr_ld(pb, pbn, wadd(q, 8 * i));
        if v > bv {
            bv = v;
            best = i;
        }
        all = wadd(all, v);
        i = i + 1;
    }
    if all == 0 {
        return 0;
    }
    cr_add(5120, best, 1);
    if j < cr_nb {
        let o = wmul(32, j);
        cr_st(bt, btn, wadd(o, 16), best);
        cr_st(bt, btn, wadd(o, 24), wmul(bv, 1000) / all);
    }
    return 0;
}

// The last state event of slot s at or before time t (index + 1; 0: none),
// from the walk's place in s backward.
fn cr_at(s: u64, t: u64) -> u64 {
    let i = cr_get(5696, s);
    if i == 0 {
        i = cr_n(s);
    }
    while i > 0 && (cr_t(s, i - 1) > t || (cr_kd(s, i - 1) >= CR_YSTART && cr_kd(s, i - 1) != CR_END)) fuel 18446744073709551615 {
        i = i - 1;
    }
    cr_set(5696, s, i);
    if i == 0 {
        cr_set(5696, s, 1);         // nothing earlier: stays at its start
    }
    return i;
}

fn cr_report() -> u64 {
    if cr_on == 0 || cr_map == 0 {
        return 0;
    }
    cr_mark(CR_END, 0);
    cr_cur = CR_END;
    cr_tb = rt_mmap(CR_TBSZ);
    let s = 0;
    // each process's time by state
    while s < CR_SLOTS fuel CR_SLOTS {
        let n = cr_n(s);
        let i = 0;
        let lt = 0;
        let lk = 0;
        while i < n fuel 18446744073709551615 {
            let k = cr_kd(s, i);
            if k < CR_YSTART || k == CR_END {
                let t = cr_t(s, i);
                if lk != 0 && lk < 64 {
                    cr_add(0, 64 * s + lk, wsub(t, lt));
                    if lk >= CR_SPIN && lk <= CR_BLOCK && i > 0 {
                        let to = cr_ag(s, i - 1);
                        if to < CR_SLOTS {
                            let wi = 8 * cr_class(s) + cr_class(to);
                            cr_add(5632, wi, wsub(t, lt));
                        }
                    }
                }
                lt = t;
                lk = k;
            }
            i = i + 1;
        }
        s = s + 1;
    }
    // the committer's blocks
    let n0 = cr_n(0);
    let nb = 0;
    let t0 = 0;
    let i = 0;
    while i < n0 fuel 18446744073709551615 {
        if cr_kd(0, i) == CR_BDONE {
            nb = wadd(nb, 1);
        }
        if cr_kd(0, i) == CR_YSTART && t0 == 0 {
            t0 = cr_t(0, i);
        }
        i = i + 1;
    }
    cr_nb = nb;
    let btn = wadd(wmul(32, nb), 64);
    let bt = rt_mmap(btn);
    let j = 0;
    i = 0;
    while i < n0 fuel 18446744073709551615 {
        if cr_kd(0, i) == CR_BDONE && j < nb {
            let o = wmul(32, j);
            cr_st(bt, btn, o, cr_ag(0, i));
            cr_st(bt, btn, wadd(o, 8), cr_t(0, i));
            j = j + 1;
        }
        i = i + 1;
    }
    // the walk back from the committer's end
    let pbn = wadd(wmul(2560, wadd(nb, 1)), 64);
    let pb = rt_mmap(pbn);
    let p = 0;
    let t = 0;
    if n0 > 0 {
        t = cr_t(0, n0 - 1);
    }
    let tend = t;
    let jumps = 0;
    let steps = 0;
    let fnum = 0;
    if nb > 0 {
        fnum = cr_ld(bt, btn, 0);
    }
    j = nb;                      // the committer's block by time (nb: after the last)
    while t > t0 && steps < 100000000 fuel 18446744073709551615 {
        steps = steps + 1;
        let e = cr_at(p, t);
        cr_tsl = p;
        if e == 0 {
            if p == 0 {
                break;
            }
            p = 0;               // before the process was forked: its parent's time
            jumps = 0;
            continue;
        }
        let k = cr_kd(p, e - 1);
        let es = cr_t(p, e - 1);
        let ts = es;
        if ts < t0 {
            ts = t0;
        }
        let to = cr_ag(p, e - 1);
        // a wait: on to the process waited on; one that was done by then
        // is taken up again where it ended
        let into = CR_SLOTS;
        if k >= CR_SPIN && k <= CR_BLOCK && to < CR_SLOTS && to != p && jumps < 4 {
            let et = cr_at(to, t);
            if et != 0 && cr_kd(to, et - 1) != CR_END {
                p = to;
                jumps = jumps + 1;
                continue;
            }
            if et > 1 && cr_t(to, et - 1) > ts {
                ts = cr_t(to, et - 1);
                into = to;
            }
        }
        jumps = 0;
        // a work state (or a wait the walk can't follow): on the path
        let c = cr_class(p);
        let d = wsub(t, ts);
        let ix = 64 * c + (k & 63);
        cr_add(4096, ix, d);
        // the block: a root process's own (its argument), else the
        // committer's by the segment's middle
        let mid = wadd(ts, d / 2);
        while j > 0 && mid <= cr_ld(bt, btn, wadd(wmul(32, j - 1), 8)) fuel 18446744073709551615 {
            j = j - 1;
        }
        let bj = j;
        let ag = cr_ag(p, e - 1);
        if c >= 2 && k <= CR_WORK && ag != 0 {
            if (ag & CR_SEQ) != 0 {
                bj = wsub(ag & (CR_SEQ - 1), 1);
            } else if ag >= fnum {
                bj = ag - fnum;
            }
            if bj > nb {
                bj = nb;
            }
        }
        let po = wmul(8, wadd(wmul(320, bj), ix));
        cr_st(pb, pbn, po, wadd(cr_ld(pb, pbn, po), d));
        t = ts;
        if into < CR_SLOTS {
            cr_set(5696, into, wsub(cr_get(5696, into), 1));   // before its end
            p = into;
            continue;
        }
        cr_set(5696, p, e - 1);
        if e == 1 {
            cr_set(5696, p, 1);
            if p != 0 {
                p = 0;
            } else {
                break;
            }
        }
    }
    let tstop = t;
    j = 0;
    while j <= nb fuel 18446744073709551615 {
        cr_bverdict(bt, btn, pb, pbn, j);
        j = wadd(j, 1);
    }
    // the lines
    let pth = 0;
    i = 0;
    while i < 512 fuel 512 {
        pth = wadd(pth, cr_get(4096, i));
        i = i + 1;
    }
    cr_s(0); put(' '); cr_s(1);
    cr_ms(pth);
    put(' '); cr_s(2);
    cr_ms(wsub(tend, t0));
    put(' '); cr_s(3);
    put_num(nb);
    put(' '); cr_s(14);
    cr_ms(wsub(tstop, t0));
    put(' '); cr_s(15);
    put_num(cr_tsl);
    put('\n');
    // the path by class and state, largest first (at most 24)
    cr_s(0); put(' '); cr_s(4);
    let shown = 0;
    let last = 18446744073709551615;
    while shown < 24 fuel 24 {
        let bi = 512;
        let bv = 0;
        i = 0;
        while i < 512 fuel 512 {
            if cr_get(4096, i) > bv && cr_get(4096, i) < last {
                bv = cr_get(4096, i);
                bi = i;
            }
            i = i + 1;
        }
        if bi == 512 || bv < 1000000 {
            break;
        }
        put(' ');
        cr_lbl(bi / 64, bi % 64);
        put('=');
        cr_ms(bv);
        last = bv;
        shown = shown + 1;
    }
    put('\n');
    // blocks by their critical stage
    cr_s(0); put(' '); cr_s(5);
    i = 0;
    while i < 512 fuel 512 {
        if cr_get(5120, i) != 0 {
            put(' ');
            cr_lbl(i / 64, i % 64);
            put('=');
            put_num(cr_get(5120, i));
        }
        i = i + 1;
    }
    put('\n');
    // waits between classes (ms)
    cr_s(0); put(' '); cr_s(6);
    i = 0;
    while i < 64 fuel 64 {
        if cr_get(5632, i) >= 1000000 {
            put(' ');
            cr_word(bufaddr(cr_cls), 64, i / 8);
            cr_s(13);
            cr_word(bufaddr(cr_cls), 64, i % 8);
            put('=');
            cr_ms(cr_get(5632, i));
        }
        i = i + 1;
    }
    put('\n');
    // each process: work, spin, sleep, blocked (ms), then its largest states
    s = 0;
    while s < CR_SLOTS fuel CR_SLOTS {
        if cr_n(s) > 0 {
            let wk = 0;
            let k = 1;
            while k <= CR_WORK fuel 32 {
                wk = wadd(wk, cr_get(0, 64 * s + k));
                k = k + 1;
            }
            cr_s(0); put(' '); cr_s(7);
            cr_word(bufaddr(cr_cls), 64, cr_class(s));
            put_num(s);
            put(' '); cr_s(8);
            cr_ms(wk);
            put(' '); cr_s(9);
            cr_ms(cr_get(0, 64 * s + CR_SPIN));
            put(' '); cr_s(10);
            cr_ms(cr_get(0, 64 * s + CR_SLEEP));
            put(' '); cr_s(11);
            cr_ms(cr_get(0, 64 * s + CR_BLOCK));
            k = 1;
            while k <= CR_WORK fuel 32 {
                if cr_get(0, 64 * s + k) >= 1000000 {
                    put(' ');
                    cr_word(bufaddr(cr_knm), 512, k);
                    put('=');
                    cr_ms(cr_get(0, 64 * s + k));
                }
                k = k + 1;
            }
            put(' '); cr_s(12);
            put_num(cr_n(s));
            put('\n');
        }
        s = s + 1;
    }
    cr_write(bt, btn);
    flush();
    return 0;
}

// tl-crit.bin: "TLCRIT01", the slot count, then per traced slot its number,
// event count and events; then the block count and per block its number,
// shipped time (ns), critical class x 64 + kind and that state's share of
// the block's path in thousandths.
@trusted("open(2) of the NUL-terminated name in its own 16-byte cr_fn (tl-crit.bin), O_WRONLY | O_CREAT | O_TRUNC, mode 0644: the fd or a negative errno") fn cr_open() -> u64 {
    return syscall6(2, bufaddr(cr_fn), 577, 420, 0, 0, 0);
}

@span(bt, btn) fn cr_write(bt: u64, btn: u64) -> u64 {
    let fd = cr_open();
    if slt(fd, 0) == 1 {
        return 0;
    }
    let h = bufaddr(cr_ts);
    cr_wr(fd, bufaddr(cr_mg), 8);
    store64(h, CR_SLOTS);
    cr_wr(fd, h, 8);
    let m = cr_map_m();
    let s = 0;
    while s < CR_SLOTS fuel CR_SLOTS {
        let n = cr_n(s);
        store64(h, s);
        store64(h + 8, n);
        cr_wr(fd, h, 16);
        let o = s * CR_SZ + CR_HDR;
        let el = 16 * n;
        cr_wr(fd, mem_sl(m, CR_MAPSZ, o, el), el);
        s = s + 1;
    }
    store64(h, cr_nb);
    cr_wr(fd, h, 8);
    let bl = wmul(32, cr_nb);
    cr_wr(fd, mem_sl(bt, btn, 0, bl), bl);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return 0;
}

// Writes the n bytes at p to fd: 0, or 1 when a write fails or 64 writes
// leave some unwritten.
@total @span(p, n) fn cr_wr(fd: u64, p: u64, n: u64) -> u64 {
    let q = 0;
    let k = 0;
    while q < n && k < 64 fuel 64 {
        let r = syscall6(1, fd, p + q, n - q, 0, 0, 0);
        if slt(r, 0) == 1 || r == 0 || r > n - q {
            return 1;
        }
        q = q + r;
        k = k + 1;
    }
    if q < n {
        return 1;
    }
    return 0;
}

// ---- root processes on cores of their own (TL_RC=1, read at imp_init) ----
// A D line's verifier starts before exec/par_ahead.tl places the TL_PARX
// workers, and pax_place kept only TL_PARX_D cores (1 unless set) for it:
// with as many workers as cores (TL_PARX=c-2 at 16 cores) the verifier, the
// D line's k - 1 helpers and the receipts verifier all shared the one CPU
// left, taking turns through sched_yield (the critical-path tracer: 200 us
// of work and 700 us of yielding a block in each, the root pipeline the
// replay's bound). TL_RC=1: pax_place keeps k cores for a D line's k root
// processes (drivers/node_follow.tl pax_dline), and each root process pins
// itself to one CPU of the set it was given: the verifier the first, helper
// w the w-th, the receipts verifier the k-th (wrapping, so with k cores it
// shares the verifier's). On by default (TL_RC unset: 2) for a D line of
// two or more root processes (imp_rc_dl, drivers/node_follow.tl) whose
// CPUs number at least its root processes; TL_RC=1 pins wherever a root
// process starts, TL_RC=0 never.
var imp_rc: u64;
var imp_rc_dl: u64;          // a D line's root processes (0: none; set before ta_start)
var imp_rc_k: [u8; 8] = "TL_RC=";

// Process pid (0: this one) onto the i-th CPU (mod their count) of its mask
// (lib/layout.tl ly_pin_nth).
fn imp_rc_pin(pid: u64, i: u64) -> u64 {
    if imp_rc == 0 || (imp_rc == 2 && imp_rc_dl < 2) {
        return 0;
    }
    let need = 2;
    if imp_rc == 2 && imp_rc_dl > 2 {
        need = imp_rc_dl;
    }
    return ly_pin_nth(pid, i, need);
}

unitless imp_pa_blk.root "a 0/1 switch: also check the block's transactions root, not a root";
unitless imp_genesis_header.nonce8 "the address of the header's 8-byte proof-of-work nonce field, not an account nonce";
unitless imp_v_gas "a 0/1 result (a V g line was read; the gas goes to a global), not gas";
unitless cr_ms "prints a nanosecond count as milliseconds; its parameter is nanoseconds and its result always 0";
unitless imp_pa_at.off "a byte offset kept u64: tl0c inlines this small helper and binds a constant argument only to a parameter spelled u64 (gen.tl il_pu64), so a unit here would change the code";
unitless imp_wm_idle.ms "a wait in milliseconds kept u64: tl0c inlines this small helper and binds a constant argument only to a parameter spelled u64 (gen.tl il_pu64), so a unit here would change the code";
unitless imp_px_pop.len "a byte length kept u64: tl0c inlines this small helper and binds a constant argument only to a parameter spelled u64 (gen.tl il_pu64), so a unit here would change the code";
unitless imp_st_begin.proot "the parent's state root address (or 0) kept u64: tl0c inlines this small helper and binds a constant argument only to a parameter spelled u64 (gen.tl il_pu64), so a unit here would change the code";
@kinds("compares CR_ kinds as numbers: those families are not enums yet");
