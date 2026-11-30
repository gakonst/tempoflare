// The default struct logger of debug_trace* (no tracer named;
// node/rpc_trace.tl replays the block with ev_trace 3, exec/trace.tl
// records the steps): revm-inspectors' geth_traces as tempo's reth writes it.
// {"failed", "gas" (the receipt's), "returnValue", "structLogs": [{"pc",
// "op", "gas", "gasCost", "depth", "error" (a halting step: Some(<revm
// InstructionResult>)), "stack" (unless disableStack), "returnData"
// (enableReturnData), "memory" (enableMemory, 32-byte chunks, none when
// empty), "storage" (SLOAD / SSTORE steps unless disableStorage: every slot
// the step's contract stored or cold-loaded so far, by key), "refund" (when
// not zero)}]}. A 0x76 batch runs under a root without steps (tempo's
// handler), so its log is empty and failed is true, as reth answers.

@deterministic;

var rk_failed: [u8; 8] = "failed";
var rk_returnValue: [u8; 16] = "returnValue";
var rk_structLogs: [u8; 16] = "structLogs";
var rk_pc: [u8; 4] = "pc";
var rk_op: [u8; 4] = "op";
var rk_gasCost: [u8; 8] = "gasCost";
var rk_depth: [u8; 8] = "depth";
var rk_stack: [u8; 8] = "stack";
var rk_memory: [u8; 8] = "memory";
var rk_returnData: [u8; 16] = "returnData";
var rk_refund: [u8; 8] = "refund";
var rk_disableStack: [u8; 16] = "disableStack";
var rk_enableMemory: [u8; 16] = "enableMemory";
var rk_enableReturnData: [u8; 24] = "enableReturnData";
var rk_dstorage: [u8; 16] = "disableStorage";
var trl_ops: [u8; 1900] = "STOP|ADD|MUL|SUB|DIV|SDIV|MOD|SMOD|ADDMOD|MULMOD|EXP|SIGNEXTEND|Unknown|Unknown|Unknown|Unknown|LT|GT|SLT|SGT|EQ|ISZERO|AND|OR|XOR|NOT|BYTE|SHL|SHR|SAR|CLZ|Unknown|KECCAK256|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|ADDRESS|BALANCE|ORIGIN|CALLER|CALLVALUE|CALLDATALOAD|CALLDATASIZE|CALLDATACOPY|CODESIZE|CODECOPY|GASPRICE|EXTCODESIZE|EXTCODECOPY|RETURNDATASIZE|RETURNDATACOPY|EXTCODEHASH|BLOCKHASH|COINBASE|TIMESTAMP|NUMBER|DIFFICULTY|GASLIMIT|CHAINID|SELFBALANCE|BASEFEE|BLOBHASH|BLOBBASEFEE|Unknown|Unknown|Unknown|Unknown|Unknown|POP|MLOAD|MSTORE|MSTORE8|SLOAD|SSTORE|JUMP|JUMPI|PC|MSIZE|GAS|JUMPDEST|TLOAD|TSTORE|MCOPY|PUSH0|PUSH1|PUSH2|PUSH3|PUSH4|PUSH5|PUSH6|PUSH7|PUSH8|PUSH9|PUSH10|PUSH11|PUSH12|PUSH13|PUSH14|PUSH15|PUSH16|PUSH17|PUSH18|PUSH19|PUSH20|PUSH21|PUSH22|PUSH23|PUSH24|PUSH25|PUSH26|PUSH27|PUSH28|PUSH29|PUSH30|PUSH31|PUSH32|DUP1|DUP2|DUP3|DUP4|DUP5|DUP6|DUP7|DUP8|DUP9|DUP10|DUP11|DUP12|DUP13|DUP14|DUP15|DUP16|SWAP1|SWAP2|SWAP3|SWAP4|SWAP5|SWAP6|SWAP7|SWAP8|SWAP9|SWAP10|SWAP11|SWAP12|SWAP13|SWAP14|SWAP15|SWAP16|LOG0|LOG1|LOG2|LOG3|LOG4|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|Unknown|CREATE|CALL|CALLCODE|RETURN|DELEGATECALL|CREATE2|Unknown|Unknown|Unknown|Unknown|STATICCALL|Unknown|Unknown|REVERT|INVALID|SELFDESTRUCT|";
// revm InstructionResult names of trace.tl's Halt halts
var trl_halts: [u8; Halt] = {
    Halt.None => "",
    Halt.Revert => "Revert",
    Halt.OutOfGas => "OutOfGas",
    Halt.OpcodeNotFound => "OpcodeNotFound",
    Halt.InvalidFE => "InvalidFEOpcode",
    Halt.StackUnderflow => "StackUnderflow",
    Halt.StackOverflow => "StackOverflow",
    Halt.InvalidJump => "InvalidJump",
    Halt.StaticChange => "StateChangeDuringStaticCall",
    Halt.CodeSizeLimit => "CreateContractSizeLimit",
    Halt.StartsWithEF => "CreateContractStartingWithEF",
    Halt.Collision => "CreateCollision",
    Halt.CallTooDeep => "CallTooDeep",
    Halt.OutOfFunds => "OutOfFunds",
    Halt.OutOfOffset => "OutOfOffset",
    Halt.NonceOverflow => "NonceOverflow",
};
var trl_some: [u8; 8] = "Some(";
const TRL_HALTN = 235;          // trl_halts' bytes: each name and its '|'
const TRL_OPSN = 1900;
var trl_off: [Off; 257];
var trl_ready: u64;
var trl_nost: u64;              // disableStorage
var trl_wb: [u8; 32];           // a stack word, big-endian
var trl_kb: [u8; 72];           // a storage key as an object key: 0x, 64 digits, NUL
var trl_eb: [u8; 64];           // a halting step's "Some(<halt>)"

fn trl_init() -> u64 {
    if trl_ready == 1 {
        return 0;
    }
    trl_ready = 1;
    let p = 0;
    let k = 0;
    while k < 256 fuel 256 {
        trl_off[k] = p;
        let j = 0;
        while j < 32 && p < TRL_OPSN && trl_ops[p] != '|' fuel 32 {
            p = p + 1;
            j = j + 1;
        }
        if p < TRL_OPSN {
            p = p + 1;
        }
        k = k + 1;
    }
    trl_off[256] = p;
    return 0;
}

// Opcode op's name, from trl_ops.
fn trl_opname(op: u64) -> u64 {
    if op >= 256 {
        return 0;
    }
    let oa = trl_off[op];
    let oe = trl_off[op + 1];
    if oe > oa && oe <= TRL_OPSN {
        let ln = oe - oa;
        if ln >= 1 && ln <= 64 {
            let m = ln - 1;
            return rj_str(mem_sl(bufaddr(trl_ops), TRL_OPSN, oa, m), m);
        }
    }
    return 0;
}

// Reads the struct logger's options (param i) into trace.tl's tr_st_*.
fn trl_parse(i: u64) -> u64 {
    tr_st_stack = 1;
    tr_st_mem = 0;
    tr_st_rd = 0;
    trl_nost = 0;
    if i >= rpc_np || i >= 64 {
        return 0;
    }
    let n = rpc_pl[i];
    if n == 0 {
        return 0;
    }
    let o = rq_param(i, n);
    if load8(o) != '{' {
        return 0;
    }
    if trl_opt(o, n, rk_disableStack) == 1 { tr_st_stack = 0; }
    if trl_opt(o, n, rk_enableMemory) == 1 { tr_st_mem = 1; }
    if trl_opt(o, n, rk_enableReturnData) == 1 { tr_st_rd = 1; }
    if trl_opt(o, n, rk_dstorage) == 1 { trl_nost = 1; }
    return 0;
}

// 1 when the options object o[0..n] sets key k to true.
@span(o, n) fn trl_opt(o: u64, n: u64, k: u64) -> u64 {
    if rq_get(o, n, k) != 1 {
        return 0;
    }
    let vo = rq_voff;
    let vn = rq_vn;
    return rq_true(mem_sl(o, n, vo, vn), vn);
}

@span(w, 32) fn trl_word_qty(w: u64) -> u64 {
    w_to_be(bufaddr(trl_wb), 0, w);
    return rj_qty_be(bufaddr(trl_wb), 32);
}

// Bytes off..off + n of step i's second record (key 32 @8, value 32 @40,
// address 20 @72).
@span(return, n) fn trl_s2b(i: u64, off: u64, n: u64) -> u64 {
    if i >= TR_MAXST {
        exit(99);
    }
    return mem_sl(mem_sl(tr_st2m(), TR_ST2B, TR_STS2 * i, TR_STS2), TR_STS2, off, n);
}

// n bytes at heap offset o.
@span(return, n) fn trl_heap(o: u64, n: u64) -> u64 {
    return mem_sl(tr_hm(), TR_HEAP, o, n);
}

// The storage map step i shows: every change of its contract up to it, the
// latest value of each key, in key order. Built as the log is written, in
// one pass (trl_sm_*): a hash finds a contract and a slot of it, and each
// contract keeps its slots in a key-ordered list, so a step costs the map
// it prints (and an insertion the walk to its place), not a scan of every
// step before it. The tables are zero-filled globals, touched only as far
// as a log uses them.
const TRL_SMH = 4194304;        // hash slots (a power of two over 2 x TR_MAXST)
var trl_sm_h: [u64; TRL_SMH];   // slot hash: entry + 1
var trl_sm_hc: [u64; TRL_SMH];  // contract hash: contract + 1
@range(4194303) var trl_sm_mask: u64;
var trl_sm_step: [u64; TR_MAXST];   // per entry: the step that first named it
var trl_sm_last: [u64; TR_MAXST];   // per entry: its latest change
var trl_sm_next: [u64; TR_MAXST];   // per entry: the next entry + 1 of its contract, by key
var trl_sm_ne: u64;
var trl_sm_cstep: [u64; TR_MAXST];  // per contract: a step naming it
var trl_sm_head: [u64; TR_MAXST];   // per contract: its first entry + 1
var trl_sm_nc: u64;

// Starts the maps for a log with up to n storage changes.
fn trl_sm_begin(n: u64) -> u64 {
    let lg = 6;
    while lg < 22 && (1 << lg) < 2 * n + 64 fuel 16 {
        lg = lg + 1;
    }
    let sz = 1 << lg;
    trl_sm_mask = sz - 1;
    let i = 0;
    while i < sz && i < TRL_SMH fuel TRL_SMH {
        trl_sm_h[i] = 0;
        trl_sm_hc[i] = 0;
        i = i + 1;
    }
    trl_sm_ne = 0;
    trl_sm_nc = 0;
    return 0;
}

@total @span(a, 20) fn trl_sm_hash_a(a: u64) -> u64 {
    return sx_mix(load64(a) ^ wmul(load64(a + 8), SX_K1) ^ wmul(load64(a + 12), SX_K2));
}

@total @span(k, 32) fn trl_sm_hash_k(k: u64) -> u64 {
    return sx_mix(load64(k) ^ wmul(load64(k + 8), SX_K1) ^ wmul(load64(k + 16), SX_K2) ^ wmul(load64(k + 24), SX_K3));
}

// The contract of the address at a: its index (made when new).
@span(a, 20) fn trl_sm_contract(a: u64, step: u64) -> u64 {
    let h = trl_sm_hash_a(a) & trl_sm_mask;
    let t = 0;
    while t < TRL_SMH fuel TRL_SMH {
        let c = trl_sm_hc[h];
        if c == 0 {
            let k = trl_sm_nc;
            if k >= TR_MAXST { rt_fatal(99); return 0; }
            trl_sm_nc = k + 1;
            trl_sm_cstep[k] = step;
            trl_sm_head[k] = 0;
            trl_sm_hc[h] = k + 1;
            return k;
        }
        if c > TR_MAXST { rt_fatal(99); return 0; }
        if mem_eq(trl_s2b(trl_sm_cstep[c - 1], 72, 20), a, 20) == 1 {
            return c - 1;
        }
        h = (h + 1) & trl_sm_mask;
        t = t + 1;
    }
    rt_fatal(99);
    return 0;
}

// Records step i's change; returns its contract.
fn trl_sm_put(i: u64) -> u64 {
    let ad = trl_s2b(i, 72, 20);
    let k = trl_s2b(i, 8, 32);
    let c = trl_sm_contract(ad, i);
    if c >= TR_MAXST { rt_fatal(99); return 0; }
    let h = (trl_sm_hash_a(ad) ^ trl_sm_hash_k(k)) & trl_sm_mask;
    let t = 0;
    while t < TRL_SMH fuel TRL_SMH {
        let e = trl_sm_h[h];
        if e == 0 {
            break;
        }
        if e > TR_MAXST { rt_fatal(99); return 0; }
        let s = trl_sm_step[e - 1];
        if mem_eq(trl_s2b(s, 8, 32), k, 32) == 1 && mem_eq(trl_s2b(s, 72, 20), ad, 20) == 1 {
            trl_sm_last[e - 1] = i;   // a later change of the same key
            return c;
        }
        h = (h + 1) & trl_sm_mask;
        t = t + 1;
    }
    let n = trl_sm_ne;
    if n >= TR_MAXST { rt_fatal(99); return 0; }
    trl_sm_ne = n + 1;
    trl_sm_h[h] = n + 1;
    trl_sm_step[n] = i;
    trl_sm_last[n] = i;
    // into the contract's list, in key order
    let prev = 0;
    let q = trl_sm_head[c];
    let w = 0;
    while q != 0 && q <= TR_MAXST && w < TR_MAXST fuel TR_MAXST {
        if trs_memcmp(trl_s2b(trl_sm_step[q - 1], 8, 32), k, 32) != 0 {
            break;
        }
        prev = q;
        q = trl_sm_next[q - 1];
        w = w + 1;
    }
    trl_sm_next[n] = q;
    if prev == 0 {
        trl_sm_head[c] = n + 1;
    } else {
        trl_sm_next[prev - 1] = n + 1;
    }
    return c;
}

fn trl_storage(i: u64) -> u64 {
    let c = trl_sm_put(i);
    if c >= TR_MAXST { rt_fatal(99); return 0; }
    rj_key(rk_storage);
    rj_obj();
    let q = trl_sm_head[c];
    let w = 0;
    while q != 0 && q <= TR_MAXST && w < TR_MAXST fuel TR_MAXST {
        let k = trl_s2b(trl_sm_step[q - 1], 8, 32);
        // the key as an object key
        trl_kb[0] = '0';
        trl_kb[1] = 'x';
        let x = 0;
        while x < 32 fuel 32 {
            let d = load8(k + x);
            trl_kb[2 + 2 * x] = hex_nib(d >> 4);
            trl_kb[3 + 2 * x] = hex_nib(d & 15);
            x = x + 1;
        }
        trl_kb[66] = 0;
        rj_key(bufaddr(trl_kb));
        rj_hex(trl_s2b(trl_sm_last[q - 1], 40, 32), 32);
        q = trl_sm_next[q - 1];
        w = w + 1;
    }
    return rj_end_obj();
}

// 1 when step i records a storage change: an SLOAD or SSTORE that did not
// halt (tempo's reth shows the map on those steps alone).
fn trl_change(i: u64) -> u64 {
    if (tr_s2(i, 0) & (TRSF_SLOAD | TRSF_SSTORE)) == 0 {
        return 0;
    }
    return trl_halt(i) == Halt.None;
}

// The halt of step i (Halt.None unless it ended its frame exceptionally).
fn trl_halt(i: u64) -> Halt {
    let f = tr_s2(i, 13);
    if tr_s2(i, 12) != 1 || f == 0 {
        return Halt.None;
    }
    let h = Halt(tr_fw(f - 1, TRF_HALT / 8));
    if h == Halt.Revert {
        return Halt.None;
    }
    return h;
}

// The returned bytes of the tx (struct logger "returnValue").
fn trl_return_value() -> u64 {
    if tr_nf == 0 {
        return rj_hex(bufaddr(trl_wb), 0);
    }
    let f = 0;
    if tr_batch == 1 {
        let l = tr_fw(0, TRF_LAST / 8);
        if l == 0 {
            return rj_hex(bufaddr(trl_wb), 0);
        }
        f = l - 1;
    }
    let st = EvStatus(tr_fw(f, TRF_ST / 8));
    if st != EvStatus.Ok && st != EvStatus.Revert {
        return rj_hex(bufaddr(trl_wb), 0);
    }
    let n = tr_fw(f, TRF_OUTN / 8);
    if n > TR_HEAP { rt_fatal(99); return 0; }
    return rj_hex(trl_heap(tr_fw(f, TRF_OUT / 8), n), n);
}

// A halting step's "error": Some(<revm InstructionResult>).
fn trl_error(h: Halt) -> u64 {
    let n = 0;
    while n < 5 fuel 5 {
        trl_eb[n] = trl_some[n];
        n = n + 1;
    }
    let p = 0;
    let k = 0;
    while k < 32 && k < h fuel 32 {
        let j = 0;
        while j < 64 && p < TRL_HALTN && trl_halts[p] != '|' fuel 64 {
            p = p + 1;
            j = j + 1;
        }
        if p < TRL_HALTN {
            p = p + 1;
        }
        k = k + 1;
    }
    let j = 0;
    while j < 32 && p < TRL_HALTN && trl_halts[p] != '|' fuel 32 {
        trl_eb[5 + j] = trl_halts[p];
        p = p + 1;
        j = j + 1;
    }
    trl_eb[5 + j] = ')';
    rj_key(rk_error2);
    return rj_str(bufaddr(trl_eb), 6 + j);
}

fn trf_struct() -> u64 {
    // A step table that filled up (TR_MAXST steps) leaves the log cut short:
    // answer the size error, as reth does for a log past
    // --rpc.max-response-size, never a partial log.
    if tr_over == 1 {
        rj_full = 1;
        return 0;
    }
    trl_init();
    rj_obj();
    rj_key(rk_failed);
    let failed = 1;
    @ignore("a failed frame leaves failed 1") if tr_batch == 0 && tr_nf > 0 && tr_fw(0, TRF_ST / 8) == EvStatus.Ok {
        failed = 0;
    }
    if tr_nf == 0 && if_success == 1 {
        failed = 0;
    }
    rj_bool(failed);
    rj_key(rk_gas);
    rj_num(if_gas_used);
    rj_key(rk_returnValue);
    trl_return_value();
    rj_key(rk_structLogs);
    rj_arr();
    let n = tr_nst;
    if trl_nost == 0 {
        trl_sm_begin(n);
    }
    if tr_batch == 1 {
        n = 0;                       // the batch root has no steps of its own
    }
    let i = 0;
    while i < n && i < TR_MAXST fuel TR_MAXST {
        let op = tr_s1(i, 1) & 255;
        rj_obj();
        rj_key(rk_pc);
        rj_num(tr_s1(i, 0));
        rj_key(rk_op);
        trl_opname(op);
        rj_key(rk_gas);
        rj_num(tr_s1(i, 2));
        // revm spends all the gas of a step that runs out of it
        let h = trl_halt(i);
        rj_key(rk_gasCost);
        if h == Halt.OutOfGas {
            rj_num(tr_s1(i, 2));
        } else {
            rj_num(tr_s1(i, 3));
        }
        rj_key(rk_depth);
        rj_num(tr_s1(i, 4));
        if h != Halt.None && h != Halt.Revert {
            trl_error(h);
        }
        if tr_st_stack == 1 {
            rj_key(rk_stack);
            rj_arr();
            let so = tr_s1(i, 6);
            let sw = tr_s1(i, 7);
            let s = 0;
            while s < sw && s < 1025 && so <= TR_HEAP fuel 1025 {
                trl_word_qty(trl_heap(so + 32 * s, 32));
                s = s + 1;
            }
            rj_end_arr();
        }
        let rn = tr_s1(i, 11);
        if tr_st_rd == 1 && rn > 0 && rn <= TR_HEAP {
            rj_key(rk_returnData);
            rj_hex(trl_heap(tr_s1(i, 10), rn), rn);
        }
        let ml = tr_s1(i, 9);
        if tr_st_mem == 1 && ml > 0 {
            rj_key(rk_memory);
            rj_arr();
            let mo = tr_s1(i, 8);
            let m = 0;
            while m < ml && m < 2147483648 && mo <= TR_HEAP fuel 67108864 {
                rj_hex(trl_heap(mo + m, 32), 32);
                m = m + 32;
            }
            rj_end_arr();
        }
        if trl_nost == 0 && trl_change(i) == 1 {
            trl_storage(i);
        }
        let rf = tr_s1(i, 5);
        if rf != 0 {
            rj_key(rk_refund);
            rj_num(rf);
        }
        rj_end_obj();
        i = i + 1;
    }
    rj_end_arr();
    return rj_end_obj();
}

unitless trl_s2b.off "a field offset in a step record, kept u64: this small accessor is inlined at callers passing const offsets, and tl0c binds a const argument only to a parameter spelled u64 (a unit here changes the ELF)";
