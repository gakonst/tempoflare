// tl-exec gas schedule as data. One table per (Ethereum base fork, Tempo
// fork): gas_set_fork(fork, tempo) fills gp[] (named parameters) and
// op_gas[] / op_valid[] / op_dyn[] (per opcode). The interpreter charges
// op_gas[op] at exactly one place (the dispatch loop, before the opcode
// runs) and every dynamic cost through gp(GP_x); gas_check() is the
// totality check over the data: every opcode the fork defines has a static
// entry, and every opcode marked dynamic names its rule. Tempo's overlays
// (crates/hardfork/src/gas_params.rs in tempoxyz/tempo) are rows applied
// on top of Osaka, the SpecId every Tempo fork maps to.

@deterministic;

const GP_WARM = 0;              // warm account or slot access (EIP-2929)
const GP_COLD_ACCOUNT = 1;      // cold account access, total (2600)
const GP_COLD_SLOAD = 2;        // cold SLOAD, total (2100)
const GP_SSTORE_SET = 3;        // 0 -> x on a clean slot (20000)
const GP_SSTORE_RESET = 4;      // x -> y on a clean slot (5000 - 2100)
const GP_SSTORE_CLEAR_REFUND = 5;  // x -> 0 refund (4800)
const GP_SSTORE_STIPEND = 6;    // SSTORE fails with gas left <= this (2300)
const GP_CALL_VALUE = 7;        // value-bearing CALL / CALLCODE (9000)
const GP_CALL_STIPEND = 8;      // stipend given with value (2300)
const GP_NEW_ACCOUNT = 9;       // CALL with value to an empty account (25000)
const GP_CREATE = 10;           // CREATE / CREATE2 base (32000)
const GP_CODE_DEPOSIT = 11;     // per byte of deployed code (200)
const GP_MEMORY = 12;           // per memory word (3), plus words^2 / 512
const GP_COPY = 13;             // per copied word (3)
const GP_KECCAK_WORD = 14;      // per hashed word (6)
const GP_LOG_DATA = 15;         // per log data byte (8)
const GP_EXP_BYTE = 16;         // per exponent byte (50)
const GP_INITCODE_WORD = 17;    // EIP-3860 per initcode word (2)
const GP_TX = 18;               // intrinsic (21000)
const GP_TX_CREATE = 19;        // intrinsic extra for a create tx (32000)
const GP_TX_DATA_ZERO = 20;     // per zero calldata byte (4)
const GP_TX_DATA_NONZERO = 21;  // per non-zero calldata byte (16)
const GP_TX_ACCESS_ADDR = 22;   // per access list address (2400)
const GP_TX_ACCESS_KEY = 23;    // per access list key (1900)
const GP_SELFDESTRUCT_NEW = 24; // SELFDESTRUCT to an empty account with balance (25000)
const GP_MAX_REFUND_QUOTIENT = 25; // refund <= gas used / this (5)
const GP_TX_FLOOR_PER_TOKEN = 26;  // EIP-7623 (10, Prague+; 0 = off)
const GP_TX_GAS_CAP = 27;       // EIP-7825 per-tx cap (0 = none; Osaka 16777216)
const GP_MAX_CODE = 28;         // EIP-170 (24576)
const GP_MAX_INITCODE = 29;     // EIP-3860 (49152)
const GP_BLOB_GAS_PER_BLOB = 30; // 131072
const GP_AUTH_EMPTY = 31;       // EIP-7702 per authorization (25000)
const GP_AUTH_REFUND = 32;      // EIP-7702 refund for an existing account (12500)
const GP_SSTORE_SET_REFUND = 33; // 0 -> x -> 0 restore refund (evm2 SstoreSetRefund: 19900; T7 5000)
const GP_N = 34;

// op_dyn[] rules: which dynamic costs an opcode adds after op_gas.
enum DynKind {
    None,
    Exp,            // GP_EXP_BYTE * bytes(exponent)
    Keccak,         // memory + GP_KECCAK_WORD * words
    Copy,           // memory + GP_COPY * words (CALLDATACOPY CODECOPY RETURNDATACOPY MCOPY)
    Extcopy,        // access + memory + GP_COPY * words
    Access,         // warm/cold account (BALANCE EXTCODESIZE EXTCODEHASH)
    Mem,            // memory expansion only (MLOAD MSTORE MSTORE8 RETURN REVERT)
    Sload,
    Sstore,
    Log,            // memory + GP_LOG_DATA * bytes
    Create,         // memory + initcode words (+ keccak words for CREATE2)
    Call,           // access + value + new account + memory + forwarded gas
    Selfdestruct,
    All,            // INVALID: all remaining gas
    TempoAccount,   // Tempo 0xef configurable-account marker (T14+): precompile gas
}

// Tempo forks in activation order (crates/hardfork/src/lib.rs). Every one
// runs on Ethereum Osaka; Fork.None is plain Ethereum (state tests).
enum Fork gate(na_tempo, dp_tempo_id, cd_fork, px_fork, df_setup, gc_fork) {
    None,
    T0 folded,    // also the node's Genesis (gas_genesis): compare through tempo_is_t0
    T1,       // TIP-1000 creation costs
    T1A,      // 30M per-tx gas cap
    T1B,
    T1C,      // MILLIS_TIMESTAMP (0x4f) removed
    T2,
    T3,
    T4,
    T5,
    T6,
    T7,      // TIP-1060 SSTORE residual + storage credits, no refund cap
    T8,
    T9,
    T10,
    T11,
    T12,
    T13,
    T14,     // 0xef configurable-account marker
    T15,
}

var gp_tab: [u64; 64];
var op_gas: [Gas; 256];
@range(1) var op_valid: [u8; 256];
var op_dyn: [u8; 256];
var gas_fork: u64;
var gas_tempo: Fork;
// 1 under the node's Genesis hardfork (before T0; moderato's first 3767359
// blocks): gas_tempo is Fork.T0, but hardfork is_t0() checks fail (the
// keychain's expiry-in-past check). Set per block by node_adapter.tl.
var gas_genesis: u64;

// A block's Tempo hardfork ordinal (crates/hardfork: Genesis, T0, T1, T1A,
// T1B, T1C, T2..T15), as the chainspec's schedule gives it: node/import.tl's
// imp_hf_at, the schedule's lookup over what imp_init (the chain id's
// built-in schedule) and the V lines set,
// is its only maker (Hardfork is gated: error 161 for a comparison, match
// or cast elsewhere), so a block's fork comes from the chainspec and from
// nowhere else. Genesis is 0 where Fork 0 is plain Ethereum: an ordinal is
// a Fork only through na_tempo (node_adapter.tl), where Genesis runs T0.
enum Hardfork gate(imp_hf_at, imp_init, na_tempo, rcw_cls, rc_be_hf, ea_env_hf, pl_env_hf) {
    Genesis,
    T0,
    T1,
    T1A,
    T1B,
    T1C,
    T2,
    T3,
    T4,
    T5,
    T6,
    T7,
    T8,
    T9,
    T10,
    T11,
    T12,
    T13,
    T14,
    T15,
}

@expand fn hf_at(h: Hardfork, k: Hardfork) -> u64 { return h >= k; }
@expand fn hf_before(h: Hardfork, k: Hardfork) -> u64 { return h < k; }
@expand fn hf_is(h: Hardfork, k: Hardfork) -> u64 { return h == k; }
@expand fn hf_isnt(h: Hardfork, k: Hardfork) -> u64 { return h != k; }
@expand fn hf_after(h: Hardfork, k: Hardfork) -> u64 { return h > k; }
// The ordinal imp_hf_at stored at p: a block env's BE_HARDFORK or
// TPE_HARDFORK word (node/import.tl writes it from the schedule).
@expand fn hf_load(p: u64) -> Hardfork { return Hardfork(load64(p)); }
// The ordinal as a number, for arithmetic, widths and table indexes (no gate).
@expand fn hf_num(h: Hardfork) -> u64 { return h; }

// Fork gates. Fork is gated (tl0c/enum.tl, error 161): outside this file
// a Fork is compared only through these predicates, which the enum pass
// expands in place (@expand: no body at run time, so a gate compiles to
// the comparison it names), and made only by na_tempo from the chainspec
// schedule's ordinal (node_adapter.tl). Rust's is_tN() is tempo_at(TN).
@expand fn tempo_at(f: Fork) -> u64 { return gas_tempo >= f; }
@expand fn tempo_before(f: Fork) -> u64 { return gas_tempo < f; }
@expand fn tempo_on() -> u64 { return gas_tempo != Fork.None; }
@expand fn fork_at(have: Fork, f: Fork) -> u64 { return have >= f; }
@expand fn fork_before(have: Fork, f: Fork) -> u64 { return have < f; }
@expand fn fork_is(have: Fork, f: Fork) -> u64 { return have == f; }
@expand fn fork_isnt(have: Fork, f: Fork) -> u64 { return have != f; }
// strictly later than f (fork_at is from f on): a fork past the known ones
@expand fn fork_after(have: Fork, f: Fork) -> u64 { return have > f; }

// Rust's is_t0(): a Tempo fork from T0 on, not Genesis. Fork.T0 is folded
// (error 89 on any comparison with it: Genesis runs as it), so a T0 gate is
// this call and cannot forget gas_genesis (#104).
@total fn tempo_is_t0() -> u64 {
    return gas_tempo != Fork.None && gas_genesis == 0;
}
@range(1) var gas_zone: u64;      // 1: a zone's schedule (gas_set_zone), 0: Tempo L1 / Ethereum

// TIP-1154 (crates/hardfork/src/constants.rs L1_COMMITMENT_READ_GAS): a zone
// reads the Tempo commitment of every account it loads from T14.
const L1_COMMITMENT_READ_GAS = 10000;

// Selects the zone schedule (1) or not (0) for every later gas_set_fork:
// gas_params.rs apply_zone, applied by zones/evm/src/lib.rs after the
// hardfork's schedule. Tempo L1 never applies it. Opt-in: nothing in exec
// or node sets it; a zone build calls gas_set_zone(1) once.
@total @pre(on <= 1) fn gas_set_zone(on: u64) -> u64 {
    gas_zone = on;
    return 0;
}

@total @pre(i < 64) fn gp(i: u64) -> u64 {
    return gp_tab[i];
}

@total @pre(op < 256 && d < 256) fn op_set(op: u64, g: u64, d: DynKind) -> u64 {
    op_gas[op] = g;
    op_valid[op] = 1;
    op_dyn[op] = d;
    return 0;
}

@total @pre(hi < 256) fn op_range(lo: u64, hi: u64, g: u64) -> u64 {
    let i = lo;
    while i <= hi fuel 256 {
        op_set(i, g, DynKind.None);
        i = i + 1;
    }
    return 0;
}

// The tables depend only on (fork, tempo, gas_zone) and nothing else
// writes them, so setting the same schedule again (every transaction) keeps
// them; gas_ver changes whenever they are rebuilt (evm.tl's dispatch table
// follows it).
var gas_ver: u64;
var gas_set_key: u64;
var gas_set_tempo: u64;

@pre(fork < 4294967296) fn gas_set_fork(fork: u64, tempo: Fork) -> u64 {
    if gas_ver != 0 && gas_set_key == fork * 2 + gas_zone && gas_set_tempo == tempo {
        return 0;
    }
    gas_ver = wadd(gas_ver, 1);
    gas_set_key = fork * 2 + gas_zone;
    gas_set_tempo = tempo;
    gas_fork = fork;
    gas_tempo = tempo;
    let i = 0;
    while i < 256 fuel 256 {
        op_gas[i] = 0;
        op_valid[i] = 0;
        op_dyn[i] = 0;
        i = i + 1;
    }
    gp_tab[GP_WARM] = 100;
    gp_tab[GP_COLD_ACCOUNT] = 2600;
    gp_tab[GP_COLD_SLOAD] = 2100;
    gp_tab[GP_SSTORE_SET] = 20000;
    gp_tab[GP_SSTORE_RESET] = 2900;
    gp_tab[GP_SSTORE_CLEAR_REFUND] = 4800;
    gp_tab[GP_SSTORE_STIPEND] = 2300;
    gp_tab[GP_CALL_VALUE] = 9000;
    gp_tab[GP_CALL_STIPEND] = 2300;
    gp_tab[GP_NEW_ACCOUNT] = 25000;
    gp_tab[GP_CREATE] = 32000;
    gp_tab[GP_CODE_DEPOSIT] = 200;
    gp_tab[GP_MEMORY] = 3;
    gp_tab[GP_COPY] = 3;
    gp_tab[GP_KECCAK_WORD] = 6;
    gp_tab[GP_LOG_DATA] = 8;
    gp_tab[GP_EXP_BYTE] = 50;
    gp_tab[GP_INITCODE_WORD] = 2;
    gp_tab[GP_TX] = 21000;
    gp_tab[GP_TX_CREATE] = 32000;
    gp_tab[GP_TX_DATA_ZERO] = 4;
    gp_tab[GP_TX_DATA_NONZERO] = 16;
    gp_tab[GP_TX_ACCESS_ADDR] = 2400;
    gp_tab[GP_TX_ACCESS_KEY] = 1900;
    gp_tab[GP_SELFDESTRUCT_NEW] = 25000;
    gp_tab[GP_MAX_REFUND_QUOTIENT] = 5;
    gp_tab[GP_TX_FLOOR_PER_TOKEN] = 0;
    gp_tab[GP_TX_GAS_CAP] = 0;
    gp_tab[GP_MAX_CODE] = 24576;
    gp_tab[GP_MAX_INITCODE] = 49152;
    gp_tab[GP_BLOB_GAS_PER_BLOB] = 131072;
    gp_tab[GP_AUTH_EMPTY] = 25000;
    gp_tab[GP_AUTH_REFUND] = 12500;
    gp_tab[GP_SSTORE_SET_REFUND] = 19900;

    // Cancun opcode set: 149 opcodes (INVALID included).
    op_set(0x00, 0, DynKind.None);          // STOP
    op_set(0x01, 3, DynKind.None);          // ADD
    op_set(0x02, 5, DynKind.None);          // MUL
    op_set(0x03, 3, DynKind.None);          // SUB
    op_range(0x04, 0x07, 5);            // DIV SDIV MOD SMOD
    op_range(0x08, 0x09, 8);            // ADDMOD MULMOD
    op_set(0x0a, 10, DynKind.Exp);          // EXP
    op_set(0x0b, 5, DynKind.None);          // SIGNEXTEND
    op_range(0x10, 0x1d, 3);            // LT .. SAR
    op_set(0x20, 30, DynKind.Keccak);       // KECCAK256
    op_set(0x30, 2, DynKind.None);          // ADDRESS
    op_set(0x31, 0, DynKind.Access);        // BALANCE
    op_range(0x32, 0x34, 2);            // ORIGIN CALLER CALLVALUE
    op_set(0x35, 3, DynKind.None);          // CALLDATALOAD
    op_set(0x36, 2, DynKind.None);          // CALLDATASIZE
    op_set(0x37, 3, DynKind.Copy);          // CALLDATACOPY
    op_set(0x38, 2, DynKind.None);          // CODESIZE
    op_set(0x39, 3, DynKind.Copy);          // CODECOPY
    op_set(0x3a, 2, DynKind.None);          // GASPRICE
    op_set(0x3b, 0, DynKind.Access);        // EXTCODESIZE
    op_set(0x3c, 0, DynKind.Extcopy);       // EXTCODECOPY
    op_set(0x3d, 2, DynKind.None);          // RETURNDATASIZE
    op_set(0x3e, 3, DynKind.Copy);          // RETURNDATACOPY
    op_set(0x3f, 0, DynKind.Access);        // EXTCODEHASH
    op_set(0x40, 20, DynKind.None);         // BLOCKHASH
    op_range(0x41, 0x46, 2);            // COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT CHAINID
    op_set(0x47, 5, DynKind.None);          // SELFBALANCE
    op_set(0x48, 2, DynKind.None);          // BASEFEE
    op_set(0x49, 3, DynKind.None);          // BLOBHASH
    op_set(0x4a, 2, DynKind.None);          // BLOBBASEFEE
    op_set(0x50, 2, DynKind.None);          // POP
    op_range(0x51, 0x53, 3);            // MLOAD MSTORE MSTORE8
    op_dyn[0x51] = DynKind.Mem;
    op_dyn[0x52] = DynKind.Mem;
    op_dyn[0x53] = DynKind.Mem;
    op_set(0x54, 0, DynKind.Sload);         // SLOAD
    op_set(0x55, 0, DynKind.Sstore);        // SSTORE
    op_set(0x56, 8, DynKind.None);          // JUMP
    op_set(0x57, 10, DynKind.None);         // JUMPI
    op_range(0x58, 0x5a, 2);            // PC MSIZE GAS
    op_set(0x5b, 1, DynKind.None);          // JUMPDEST
    op_range(0x5c, 0x5d, 100);          // TLOAD TSTORE
    op_set(0x5e, 3, DynKind.Copy);          // MCOPY
    op_set(0x5f, 2, DynKind.None);          // PUSH0
    op_range(0x60, 0x9f, 3);            // PUSH1..32 DUP1..16 SWAP1..16
    let n = 0;
    while n <= 4 fuel 5 {
        op_set(0xa0 + n, 375 * (n + 1), DynKind.Log);   // LOGn: 375 + 375 per topic
        n = n + 1;
    }
    op_set(0xf0, 32000, DynKind.Create);    // CREATE (op_gas is GP_CREATE, set below)
    op_set(0xf1, 0, DynKind.Call);          // CALL
    op_set(0xf2, 0, DynKind.Call);          // CALLCODE
    op_set(0xf3, 0, DynKind.Mem);           // RETURN
    op_set(0xf4, 0, DynKind.Call);          // DELEGATECALL
    op_set(0xf5, 32000, DynKind.Create);    // CREATE2
    op_set(0xfa, 0, DynKind.Call);          // STATICCALL
    op_set(0xfd, 0, DynKind.Mem);           // REVERT
    op_set(0xfe, 0, DynKind.All);           // INVALID
    op_set(0xff, 5000, DynKind.Selfdestruct); // SELFDESTRUCT

    if fork >= FORK_PRAGUE {
        gp_tab[GP_TX_FLOOR_PER_TOKEN] = 10;   // EIP-7623
    }
    if fork >= FORK_OSAKA {
        op_set(0x1e, 5, DynKind.None);            // CLZ (EIP-7939)
        gp_tab[GP_TX_GAS_CAP] = 16777216;     // EIP-7825
    }

    // Tempo overlays (tempoxyz/tempo crates/hardfork/src/gas_params.rs).
    if tempo >= Fork.T1 {
        // evm2 charges SstoreStatic (100) + SstoreSetWithoutLoadCost, which Tempo
        // sets absolutely: TIP-1000 SSTORE_CREATE_COST 250000 (gas_params.rs apply_t1).
        gp_tab[GP_SSTORE_SET] = 250100;
        gp_tab[GP_CREATE] = 500000;           // CONTRACT_CREATE_COST
        gp_tab[GP_TX_CREATE] = 500000;
        gp_tab[GP_NEW_ACCOUNT] = 250000;      // NEW_ACCOUNT_COST
        gp_tab[GP_SELFDESTRUCT_NEW] = 250000;
        gp_tab[GP_CODE_DEPOSIT] = 1000;
        gp_tab[GP_AUTH_EMPTY] = 12500;
        gp_tab[GP_AUTH_REFUND] = 0;
    }
    if tempo >= Fork.T1A {
        gp_tab[GP_TX_GAS_CAP] = 30000000;     // TEMPO_T1_TX_GAS_LIMIT_CAP
    }
    // Tempo's opcode table (crates/evm/src/handler/config.rs,
    // tempo_opcode_config): MILLIS_TIMESTAMP before T1C, the SSTORE override
    // (storage credits from T7, same static entry), 0xef from T14.
    if tempo != Fork.None && tempo < Fork.T1C {
        op_set(0x4f, 2, DynKind.None);            // MILLIS_TIMESTAMP
    }
    if tempo >= Fork.T14 {
        op_set(0xef, 0, DynKind.TempoAccount);   // only runs as the configurable-account code
    }
    if tempo >= Fork.T7 {
        gp_tab[GP_SSTORE_SET] = 5100;         // 100 + TIP-1060 residual 5000 (credits hook charges the rest)
        gp_tab[GP_SSTORE_SET_REFUND] = 5000;  // apply_t7 SstoreSetRefund
        gp_tab[GP_SSTORE_CLEAR_REFUND] = 0;
        gp_tab[GP_MAX_REFUND_QUOTIENT] = 1;
    }
    // apply_zone (TIP-1154): from T14 a zone's cold account access
    // (ColdAccountAdditionalCost: every cold account load, the handler's
    // account_access_gas) and each access-list address pay the commitment read.
    if gas_zone == 1 && tempo >= Fork.T14 {
        gp_tab[GP_COLD_ACCOUNT] = wadd(gp_tab[GP_COLD_ACCOUNT], L1_COMMITMENT_READ_GAS);
        gp_tab[GP_TX_ACCESS_ADDR] = wadd(gp_tab[GP_TX_ACCESS_ADDR], L1_COMMITMENT_READ_GAS);
    }
    op_gas[0xf0] = gp_tab[GP_CREATE];
    op_gas[0xf5] = gp_tab[GP_CREATE];
    return 0;
}

// Number of opcodes the current fork defines.
fn gas_op_count() -> u64 {
    let c = 0;
    let i = 0;
    while i < 256 fuel 256 {
        c = wadd(c, op_valid[i]);
        i = i + 1;
    }
    return c;
}

// Totality over the data: returns 0 when every defined opcode with no
// dynamic rule has a static cost (STOP and INVALID are the only free or
// all-gas ones), every dynamic rule is known, and undefined opcodes carry
// no cost; else 1 + the first offending opcode.
@total fn gas_check() -> u64 {
    let i = 0;
    while i < 256 fuel 256 {
        if op_valid[i] == 1 {
            if op_dyn[i] > DynKind.TempoAccount {
                return 1 + i;
            }
            if op_dyn[i] == DynKind.None && op_gas[i] == 0 && i != 0x00 {
                return 1 + i;
            }
        } else {
            if op_gas[i] != 0 || op_dyn[i] != 0 {
                return 1 + i;
            }
        }
        i = i + 1;
    }
    return 0;
}
unitless gas_fork "the active hardfork id (FORK_*) gas_set_fork selected, not an amount of gas";
unitless gas_genesis "a 0/1 flag for the node's Genesis hardfork, not an amount of gas";
unitless gas_zone "a 0/1 flag selecting the zone gas schedule, not an amount of gas";
unitless gas_ver "a counter bumped each time the gas tables are rebuilt, not an amount of gas";
unitless gas_set_key "the cache key (fork * 2 + zone flag) of the last schedule built, not an amount of gas";
unitless gas_set_tempo "the Tempo fork of the last schedule built, not an amount of gas";
