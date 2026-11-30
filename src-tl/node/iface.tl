// Block import interfaces (node lane). Each function here is a seam owned by
// another lane; this file declares them and their result globals, and the
// stub bodies (IfRes.Unavailable) live in node/iface_*_stub.tl so the
// import pipeline (node/import.tl) runs end to end today and counts how far
// each block gets. An owning lane replaces a stub by shipping a file that
// defines the same function and dropping this one from the build list.
//
// Conventions: every argument is a u64; byte strings are arena addresses
// (an address is 20 bytes, a hash or U256 word 32 bytes, big-endian);
// functions return a status, and further results go in the if_* globals.
// tx is a codec pool slot of kind FieldKind.Tx (node/tempo.tl): po[tx] = the type
// byte, pv[tx] = the struct slot of its fields.

@deterministic;

// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,  // stub: the owning lane has not implemented it
    Invalid,  // the input is invalid (block must be rejected)
    NotPrecompile,  // precompile dispatch: no precompile at that address
}
const XE_PASS = 1000;       // src-tl/xe's xe_run_tx: not run by xe, the import runs exec_tx

// Block environment: an arena record of BE_SIZE bytes filled by
// imp_block_env() from the header, read by exec_tx and precompiles.
const BE_NUMBER = 0;        // u64
const BE_TIMESTAMP = 8;     // u64 seconds
const BE_MILLIS = 16;       // u64 timestamp_millis_part (0..999)
const BE_GAS_LIMIT = 24;    // u64 block gas limit
const BE_BASE_FEE = 32;     // u64 base fee per gas
const BE_GENERAL_GAS = 40;  // u64 Tempo general (non-payment) gas limit
const BE_SHARED_GAS = 48;   // u64 Tempo shared gas limit
const BE_CHAIN_ID = 56;     // u64
const BE_HARDFORK = 64;     // u64 Tempo fork ordinal (HF_* in import.tl)
const BE_COINBASE = 72;     // 20 bytes (beneficiary), zero padded to 32
const BE_PREVRANDAO = 104;  // 32 bytes (mix hash)
const BE_PARENT_HASH = 136; // 32 bytes
const BE_BEACON_ROOT = 168; // 32 bytes (parent beacon block root, zero if absent)
const BE_SIZE = 200;
// The env record's quantity fields (tl0c/units.tl): load64(env + BE_NUMBER) is a
// BlockNum, a store there takes one, and so on.
field BE_NUMBER: BlockNum;
field BE_TIMESTAMP: Timestamp;
field BE_MILLIS: Millis;
field BE_GAS_LIMIT: Gas;
field BE_BASE_FEE: GasPrice;
field BE_GENERAL_GAS: Gas;
field BE_SHARED_GAS: Gas;
field BE_CHAIN_ID: ChainId;

// --- sender recovery (lane node-tx) ---------------------------------------
// Recovers the signer of tx (secp256k1, P256 or WebAuthn for 0x76 per its
// signature type; fee payer is separate) and writes its 20-byte address to
// out20. IfRes.Invalid for a bad signature.
// Implemented by node/sighash.tl (built in after node/sig.tl), with the
// crypto primitives from src-tl/crypto/hooks.tl;
// it answers with the same 0 / 1 unavailable / 2 invalid convention.

// --- execution (lane tl-exec, agent 44) -----------------------------------
// Executes tx from sender (20 bytes at sender) in env (BE_* record) against
// the state behind the state_* functions, applying its writes. On IfRes.Ok
// sets: if_success (1 success, 0 revert/halt), if_gas_used (gas charged to
// this tx, refunds applied), if_logs / if_logs_len (the RLP list of its logs,
// each [address, [topics...], data], as receipts encode them). IfRes.Invalid:
// the tx is not includable (nonce, balance, gas limit), so the block is bad.
var if_success: u64;
var if_extra: u64;      // the block's header extra data (import.tl, before exec_block_end)
var if_extra_len: Len;
var if_epoch_len: Len;  // the chain's epoch length (the follower's E line; 0: 21600, presto)
var if_txquiet: u64;   // 1: exec_tx prints no TXG debug lines (replay)
var if_nohist: u64;    // 1: commits file no history for older-block proofs (a replay with no RPC)
var if_gas_used: Gas;
var if_logs: u64;
var if_logs_len: Len;
// 0, or the receipt's tail the handler wrote with if_logs (node/handler.tl
// hd_logs_build: import.tl imp_px_rt's layout, its bloom that list's), for
// imp_receipt_put while if_logs is if_rtail + 267
var if_rtail: u64;
//
// In-block parallel execution (node/import.tl imp_px_*): a worker process
// calls exec_par_run(tx, sender, env, rec, cap) -> the length of the record
// it wrote at rec (the tx's node reads with their answers, its writes, its
// result), or 0 when the tx must run on the committer. The committer calls
// exec_par_commit(rec, n, env) -> IfRes.Ok after replaying a record (n bytes:
// every record call takes its length after it) whose reads
// still hold (if_success, if_gas_used and if_logs set as exec_tx would),
// IfRes.Invalid when one does not (nothing written), IfRes.Unavailable when a
// write failed; exec_par_sync() before it runs exec itself; and
// exec_par_begin(1) once the workers forked, exec_par_begin(0) after the
// block (from then to there it notes every node write, so a record's read
// of a key no tx of the block wrote needs no check). Sender affinity:
// exec_par_keep(1) in a worker keeps its txs' writes in its own state;
// exec_par_full(1) before a commit checks every read of that record.
// Sharded commit: exec_par_wkeys(rec, n, out, ob) lists a record's written
// keys (ob bytes at out), exec_par_kinit(tab, cap) / exec_par_kput(tab,
// key, w) build an owner table part, exec_par_cls(rec, n, tabs, tn, nw, w)
// -> 1 when no other worker wrote a key the record reads (2 else; nw parts
// in tn bytes at tabs), and exec_par_fast(1) before a commit checks only
// that record's delta-window slots; exec_par_index(rec, n, out, room) in
// the worker writes the record's fast-commit index (its delta-window
// reads' and first write's offsets), exec_par_fidx(index, its bytes) hands
// it to the committer with exec_par_fast(1); exec_par_trust(rec, n, env,
// w, index, its bytes) takes a record on its index alone when it can.
var if_root_here: u64; // 1: state roots only in this process (STATE_FILES=full with TL_FULL_R3=1: r3's producer, store/state_r3.tl): no build child
unitless if_root_here "a 0/1 switch: state roots only in this process, not a root";
var if_par_veto: u64;  // 1: every node read must happen in this process (trace capture; disk3's one-writer table): no workers, no build child


// fn exec_genesis_fork(hf) -> status
// The hardfork active at genesis (node ordinal), from imp_init once the fork
// table is set.
// fn exec_start() -> status
// One-time execution start-up (tl-exec's na_init -> exec_init: every
// allocation the EVM needs), called by imp_init before any other exec_* or
// precompile call. Idempotent.
//
// Block-level system work before/after the txs (beacon root, Tempo
// end-of-block hooks). Same status convention.


// --- Tempo precompiles (lane precompiles, agent 45) -----------------------
// Called by exec for a CALL to addr20 (20 bytes). Input is in_len bytes at
// inp. IfRes.NotPrecompile when addr20 is not a Tempo precompile. On IfRes.Ok
// sets if_pc_success, if_pc_out / if_pc_out_len (return data, arena) and
// if_pc_gas (gas used). caller20 and value32 are the call frame's caller and
// value; state goes through the state_* functions.
var if_pc_success: u64;
var if_pc_out: u64;
var if_pc_out_len: Len;
var if_pc_gas: Gas;


// TIP-1114 configurable accounts (T14 0xef marker): exec calls this for a
// call into an account whose code is the 0xef configurable-account shim.
// Same answers as tempo_precompile_call (if_pc_*), with if_pc_success 2 for
// an exceptional halt.
// fn tempo_account_call(account20: u64, inp: u64, in_len: u64, gas: u64, env: u64) -> u64

// BLOCKHASH: the hashes of the last 256 blocks the node imported, by
// number % 256 (node/import.tl's imp_advance puts each new head, and the
// current block's parent hash from its header). The EVM only asks for
// num-256 <= n < num (evm.tl op 0x40 answers 0 outside). exec's
// node_adapter.tl tempo_blockhash answers from here, then from the EIP-2935
// history slot in the node's state; a hash neither holds (a witness replay
// or snapshot resume younger than 256 blocks) sets if_bh_miss, which makes
// the block's execution unavailable rather than wrong.
const IF_BH_N = 8192;         // 256 x 32 bytes
var if_bh: u64;               // IF_BH_N bytes
var if_bh_num: [u64; 256];    // number + 1 of the hash in each slot, 0 empty
var if_bh_miss: u64;

// The BLOCKHASH ring, made on first use.
@total @once fn if_bh_init() -> u64 {
    if if_bh == 0 {
        if_bh = nd_alloc(IF_BH_N);
    }
    return if_bh;
}

@span(h32, 32) fn if_bh_put(n: u64, h32: u64) -> u64 {
    if_bh_init();
    if if_bh == 0 {
        return 0;                       // never: if_bh_init allocates it
    }
    let s = n % 256;
    rlp_copy(mem_sl(if_bh, IF_BH_N, 32 * s, 32), h32, 32);
    if_bh_num[s] = wadd(n, 1);
    return 0;
}

// The hash of block n into out32: 1 when the ring holds it, else 0.
@span(out32, 32) fn if_bh_get(n: u64, out32: u64) -> u64 {
    let s = n % 256;
    if if_bh == 0 || if_bh_num[s] != wadd(n, 1) {
        return 0;
    }
    rlp_copy(out32, mem_sl(if_bh, IF_BH_N, 32 * s, 32), 32);
    return 1;
}

@total fn if_bh_reset() -> u64 {
    let i = 0;
    while i < 256 fuel 256 {
        if_bh_num[i] = 0;
        i = i + 1;
    }
    return 0;
}

// --- state (lane tl-store, agent 48) --------------------------------------
// state_begin_block opens a block's write set on top of the parent state
// whose root is parent_root32 (0, or 32 bytes: 0 checks no parent root).
// Reads see writes made since. ovl_open and ovl_drop take a 32-byte digest
// or 0 (the committed head; the open block).

// Account of addr20: sets if_nonce and writes balance (32) to bal32 and the
// code hash (32) to codehash32. A missing account reads as nonce 0, balance
// 0, code hash keccak("").
@cell(nonce) var if_nonce: Nonce;
// The record the full state (store/state.tl) last wrote for
// bk_state_set_account or bk_state_sstore, maybe stale: exec/par_ahead.tl
// logs it as a hint the workers take only when it holds that key
var if_rec: u64;



// TIP-1108 config commitment (T14+, TIP-1113 root-key retirement):
// Tempo's account trie leaf carries it as alloy-trie's account extension, a
// fifth RLP item present only when non-empty: the byte string 0x00 || h
// (h a non-zero 32-byte hash; crates/primitives/src/account/mod.rs
// encode_config_commitment / decode_config_commitment), so a leaf with one
// is rlp([nonce, balance, storage_root, code_hash, 0x00 || h]).
//
// fn state_config_commitment(addr20, out32) -> status
// The commitment of addr20 into out32: zero when it has none or does not
// exist. IfRes.Unavailable when the backend cannot tell (a witness node is
// missing; a prestate table at T14+, which never sees extensions);
// IfRes.Invalid when the parent state's extension is not what Tempo decodes
// (an empty fifth item, a tag other than 0x00, a length other than 33, an
// explicit zero hash, extra items, or any extension before T14).
//
// fn state_set_config_commitment(addr20, h32) -> status
// Sets it (a zero h32 clears it), journaled like state_set_account (a
// revert restores the old one); a missing account is created (nonce 0,
// balance 0, empty code). state_destroy clears it. Account writes
// (state_set_account / state_set_code) keep it.
//
// The block's fork for the extension rule: node ordinal (HF_* in
// import.tl, the BE_HARDFORK value), set by imp_block before
// state_begin_block; IF_HF_T14 is T14's ordinal.
var if_state_hf: u64;
const IF_HF_T14 = 18;

// Storage word of addr20 at slot32 into out32 (zero when unset). A
// backend that keeps an entry per slot may leave its handle in if_shint
// (0: none); exec keeps it with its own entry and hands it back in
// if_shint before it writes that slot (state_sstore), so the backend can
// skip finding the entry again. A hint is only a hint: the backend checks
// it names a live entry of the same address and slot, else looks it up.
// A hint lives one block: exec stamps its kept hints with the cache
// generation (reset at every block) and a backend clears if_shint at
// state_begin_block.
var if_shint: u64;


// Code for a code hash: sets if_code / if_code_len (arena).
var if_code: u64;
var if_code_len: Len;



// fn state_destroy(addr20) -> status
// Deletes the account and all its storage (SELFDESTRUCT of an account
// created in the same tx, EIP-161 touch-delete of an empty account).
// Journaled: state_revert to a checkpoint before it restores the account
// and its storage. After it, state_account reads nonce 0 / balance 0 /
// keccak("") and state_sload reads zero for every slot (the parent's
// storage is not resurrected); a later state_set_account / state_set_code /
// state_sstore recreates the account with empty storage (storage root =
// empty-trie root, plus only the slots written after the destroy).
//
// fn state_exists(addr20) -> 0/1 (a value, not a status)
// 1 when the account is in the parent state and not destroyed since, or
// was written (state_set_account / state_set_code / state_sstore) this
// block. Lets exec tell an existing empty account (EIP-161 touch-delete,
// via state_destroy) from an absent one. The witness-backed state answers
// from the parent trie.
//
// fn state_has_storage(addr20) -> 0/1 (a value, not a status)
// 1 when the account's storage is non-empty now: the parent storage root
// is not the empty-trie root (with this block's slot writes applied),
// unless destroyed this block, or a slot written this block is non-zero
// (EIP-7610 create collision). A missing witness node answers 1.

// Checkpoints for a tx (revert undoes writes since the checkpoint).


// The state root after this block's writes, into out32.

// Makes this block's writes the new parent state (after the roots matched).

// Drops this block's writes (block rejected).
