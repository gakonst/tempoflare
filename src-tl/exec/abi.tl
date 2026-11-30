// tl-exec: the EVM in tempolang (tl0 for now). This file is the contract
// between the pieces of src-tl/exec/, built together by stage0 as
//   tlc build0 $(tests/evm/files.sh src-tl/exec/drivers/statetest.tl) -o statetest
// (the file list lives in src-tl/exec/build.d/*.list, one list per owner)
// (abi.tl first: it holds only constants, so every later file may use them).
//
// Value conventions (every tl0 value is a u64):
// - A WORD is a 256-bit EVM value at an arena address w (arena_alloc(32)):
//   four u64 limbs, little-endian, limb k at w + 8k (limb 0 least
//   significant). Word functions take addresses and return u64; a
//   destination may alias any source.
// - A BYTE BUFFER is (addr, len) over arena memory, read with load8/store8.
// - An ADDRESS (20 bytes) is held as a WORD whose top 12 bytes are zero.
// - Booleans are 0/1. Functions that only write return 0.
//
// word.tl (pure 256-bit arithmetic, EVM semantics: division by zero is 0,
// signed ops are two's complement, shifts >= 256 give 0 / sign fill):
//   w_new() -> w              arena_alloc(32)
//   w_zero(d) w_copy(d, a) w_set64(d, v) w_low64(a) w_fits64(a)
//   w_is_zero(a) w_eq(a, b) w_lt(a, b) w_gt(a, b) w_slt(a, b) w_sgt(a, b)
//   w_add w_sub w_mul w_div w_sdiv w_mod w_smod (d, a, b)
//   w_addmod(d, a, b, n) w_mulmod(d, a, b, n) w_exp(d, base, e)
//   w_signext(d, b, x) w_byte(d, i, x) w_shl(d, shift, v) w_shr(d, shift, v)
//   w_sar(d, shift, v) w_clz(d, a)
//   w_and w_or w_xor (d, a, b) w_not(d, a)
//   w_from_be(d, buf, off, n)   d = the n (<= 32) big-endian bytes buf[off..off+n]
//   w_to_be(buf, off, a)        writes a as 32 big-endian bytes at buf[off..]
//   w_bytelen(a)                number of significant bytes (EXP gas)
// crypto/keccak.tl (crypto lane) + hash.tl:
//   keccak256(src, n, dst)     32-byte digest at arena dst
//   keccak256_mem(a, n)        digest in kout[0..32] / kh[0..4]
//   w_keccak(d, buf, off, n)   the digest as a WORD
//
// state.tl (world state with a journal; accounts are dense indices):
//   sx_reset()
//   acct_find(addr_w) -> i + 1, or 0 when absent (or deleted)
//   acct_get(addr_w) -> i       find or create (empty: nonce 0, balance 0, no code)
//   acct_addr(i) -> w  acct_balance(i) -> w (mutable)  acct_nonce(i)
//   acct_set_nonce(i, n)  acct_set_code(i, buf, n)
//   acct_code(i) -> buf  acct_code_len(i)
//   acct_count() -> n     accounts 0..n-1 ever created (check acct_live)
//   acct_live(i)          1 unless deleted (selfdestruct, EIP-161 touch-delete)
//   sto_set(i, key_w, val_w)   genesis write: current = original = val
//   sto_get(i, key_w, out_w)   current value
//   sto_count_nonzero(i)       live slots with a non-zero current value
//   sto_slot(i, k, key_out_w, val_out_w) -> 1 for the k-th non-zero slot
//
// tx.tl (one transaction against the state, fork rules applied):
//   env_set(ENV_x, w)  tx_reset()  tx_set(TX_x, w)  tx_set_data(buf, off, n)
//   tx_add_access(addr_w) -> j   tx_add_access_key(j, key_w)
//   tx_add_blob_hash(w)  tx_set_fork(FORK_x)
//   tx_run() -> TxErr.None when applied, else another TxErr (the tx is invalid; the
//   state is left as it was before tx_run)

@deterministic;

// Units (tl0c/units.tl): Gas, Nonce, BlockNum, Timestamp, Millis and the
// addresses of fee words (AmountW, PriceW, Addr20) are rt.tl's domain
// units, declared once for every program.

const FORK_CANCUN = 0;
const FORK_PRAGUE = 1;
const FORK_OSAKA = 2;

const ENV_COINBASE = 0;
const ENV_NUMBER = 1;
const ENV_TIMESTAMP = 2;
const ENV_GASLIMIT = 3;
const ENV_BASEFEE = 4;
const ENV_PREVRANDAO = 5;
const ENV_DIFFICULTY = 6;
const ENV_EXCESS_BLOB_GAS = 7;
const ENV_CHAINID = 8;
const ENV_N = 9;
const EV_ENV_BYTES = 288;   // 32 * ENV_N

const TX_SENDER = 0;
const TX_TO = 1;            // the call target; ignored when TX_IS_CREATE is 1
const TX_IS_CREATE = 2;     // 1 when "to" is empty
const TX_VALUE = 3;
const TX_GASLIMIT = 4;
const TX_GASPRICE = 5;      // legacy and 2930 txs
const TX_MAX_FEE = 6;       // 1559+: maxFeePerGas
const TX_MAX_PRIORITY = 7;  // 1559+: maxPriorityFeePerGas
const TX_NONCE = 8;
const TX_TYPE = 9;          // 0 legacy, 1 access list, 2 1559, 3 blob, 4 set-code
const TX_MAX_BLOB_FEE = 10;
const TX_CHAIN = 11;         // the chain id the tx is signed for (TX_HAS_CHAIN 1)
const TX_HAS_CHAIN = 12;     // 1: a typed or EIP-155 legacy tx, checked against ENV_CHAINID
const TX_N = 13;

enum TxErr {
    None,           // includable
    Nonce,
    Funds,
    IntrinsicGas,
    Gaslimit,       // above the block gas limit or the fork's cap
    Fee,            // max fee below base fee, priority above max, ...
    SenderCode,     // EIP-3607
    Initcode,       // EIP-3860 initcode too large
    Blob,
    Type,           // tx type not enabled in the fork
    Other,
}
