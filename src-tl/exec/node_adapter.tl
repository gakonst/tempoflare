// tl-exec node_adapter.tl: the execution seam of node/iface.tl
// (na_exec_tx, called by node handler.tl's exec_tx / exec_block_begin / exec_block_end) over tl-exec's tx.tl.
// Node build only: rt, node codec (rlp, codec, tempo, sig, sighash),
// node/iface.tl without its exec_* stubs, the tl-exec lists without
// tempo_iface_stub.tl, then this file.
//
// State: tl-exec runs on its in-memory state (state.tl), filled lazily:
// with tp_miss on, state.tl's first sight of an account or storage slot
// loads it from state_account / state_code / state_sload (tempo.tl
// tp_miss_*). After each tx every live account and every changed storage
// slot goes back through state_set_account / state_set_code / state_sstore;
// accounts deleted in the tx go first through state_destroy (tempo.tl
// tp_write_back). The EIP-7610 collision check asks state_has_storage for
// addresses whose slots were never loaded.

@deterministic;

var na_inited: u64;
var na_full_state: u64;    // 1 when the node answers account absence authoritatively (full state or witness):
                           // enables the EIP-2935 skip and the fork-marker deploys
var na_genesis_fork: Fork; // Fork of the chain's genesis timestamp, set by the node; 0 (unknown)
                           // counts as pre-T13, so Zone runtime upgrades apply whenever live
var na_w: u64;             // scratch words na_w + 32k, k < 16
var na_b: u64;             // 64 scratch bytes
var na_logs: u64;          // 8 bytes: the empty log list
var na_pre: u64;          // accounts preloaded this block (count)
var na_txerr: TxErr;      // tx.tl's TxErr of the last na_exec_tx that was not includable (None otherwise)

fn na_init() -> u64 {
    if na_inited == 1 {
        return 0;
    }
    na_inited = 1;
    exec_init();                     // every tl-exec one-time allocation (init.tl)
    sx_dl_on();                      // state.tl: per-tx dirty lists
    tx_reset();
    na_w = rt_alloc(32 * 16);
    na_b = rt_alloc(64);
    na_logs = rt_alloc(8);
    return 0;
}

@span(return, 32) @pre(k <= 15) fn na_tw(k: u64) -> u64 {
    if na_w == 0 { rt_fatal(99); return 0; }
    return na_w + 32 * k;
}

// The EIP-2935 history contract 0x0000F90827F1C53a10cb7A02335B175320002935
// as a 20-byte address zero padded to 32 bytes at a.
@span(a, 32, return, 32) fn na_hist_addr(a: u64) -> u64 {
    na_zero32(a);
    span_st8(a, 32, 2, 0xf9); span_st8(a, 32, 3, 0x08); span_st8(a, 32, 4, 0x27); span_st8(a, 32, 5, 0xf1);
    span_st8(a, 32, 6, 0xc5); span_st8(a, 32, 7, 0x3a); span_st8(a, 32, 8, 0x10); span_st8(a, 32, 9, 0xcb);
    span_st8(a, 32, 10, 0x7a); span_st8(a, 32, 11, 0x02); span_st8(a, 32, 12, 0x33); span_st8(a, 32, 13, 0x5b);
    span_st8(a, 32, 14, 0x17); span_st8(a, 32, 15, 0x53); span_st8(a, 32, 16, 0x20); span_st8(a, 32, 17, 0x00);
    span_st8(a, 32, 18, 0x29); span_st8(a, 32, 19, 0x35);
    return a;
}

// Its storage slot n % 8191 as a 32-byte big-endian key at k.
@span(k, 32, return, 32) fn na_hist_key(k: u64, n: u64) -> u64 {
    na_zero32(k);
    let slot = n % 8191;
    let i = 0;
    while i < 8 fuel 8 {
        span_st8(k, 32, 31 - i, (slot >> (8 * i)) & 255);
        i = i + 1;
    }
    return k;
}

// Zeroes the 32 bytes at d.
@span(d, 32) fn na_zero32(d: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        span_st64(d, 4, i, 0);
        i = i + 1;
    }
    return 0;
}

// 1 when the 32 bytes at d are zero.
@span(d, 32) fn na_iszero32(d: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        if span_ld64(d, 4, i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Halting checks on states the node never hands over (a codec slot past
// the pool, a block number of 2^64 - 1): each stands where the unchecked
// code trapped.
const NA_BAD = 97;

fn na_bad() -> ! {
    rt_fatal(NA_BAD);
    return 0;
}

// The node codec's pool (node/codec.tl) as the tx decoder left it.
fn na_v(i: u64) -> u64 {
    if i < POOL { return pv[i]; }
    return rt_fatal(NA_BAD);
}

fn na_o(i: u64) -> u64 {
    if i < POOL { return po[i]; }
    return rt_fatal(NA_BAD);
}

fn na_l(i: u64) -> u64 {
    if i < POOL { return pl[i]; }
    return rt_fatal(NA_BAD);
}

fn na_p(i: u64) -> u64 {
    if i < POOL { return pp[i]; }
    return rt_fatal(NA_BAD);
}

// Word d from the big-endian span of codec slot f (FieldKind.Uint / FieldKind.Fix).
fn na_span(d: u64, f: u64) -> u64 {
    w_zero(d);
    if na_l(f) != 0 {
        w_from_be(d, na_o(f), 0, na_l(f));
    }
    return d;
}

// Address word d from 20 bytes at a.
@total fn na_addr(d: u64, a: u64) -> u64 {
    w_from_be(d, a, 0, 20);
    return d;
}

// Node hardfork ordinal (Genesis, T0, T1, T1A, ..., T13) to gas.tl Fork:
// the same numbering from T0; Genesis runs T0 rules.
@total fn na_tempo(hf: Hardfork) -> Fork {
    if hf == Hardfork.Genesis {
        return Fork.T0;
    }
    return Fork(hf);       // a hardfork ordinal past Genesis is the Fork of the same number
}

@span(env, TPE_SIZE) fn exec_block_begin(env: u64) -> u64 {
    tx_reset();
    let w = na_tw(0);
    w_set64(w, load64(env + TPE_NUMBER));
    env_set(ENV_NUMBER, w);
    w_set64(w, load64(env + TPE_TIMESTAMP));
    env_set(ENV_TIMESTAMP, w);
    w_set64(w, load64(env + TPE_GAS_LIMIT));
    env_set(ENV_GASLIMIT, w);
    w_set64(w, load64(env + TPE_BASE_FEE));
    env_set(ENV_BASEFEE, w);
    w_set64(w, load64(env + TPE_CHAIN_ID));
    env_set(ENV_CHAINID, w);
    w_from_be(w, env, TPE_COINBASE, 20);
    env_set(ENV_COINBASE, w);
    w_from_be(w, env, 104, 32);      // BE_PREVRANDAO
    env_set(ENV_PREVRANDAO, w);
    tx_set_fork(FORK_OSAKA);
    tx_set_tempo(na_tempo(hf_load(env + TPE_HARDFORK)));
    gas_genesis = 0;
    if load64(env + TPE_HARDFORK) == 0 {
        gas_genesis = 1;
    }
    tempo_set_millis(load64(env + TPE_MILLIS));
    tp_env_ext = env;
    tempo_cc_reset();
    tp_miss = 0;
    sx_reset();
    tp_miss = 1;                     // every first access loads from state_*
    na_eip2935(env);
    na_bh_note(env);
    na_fork_markers();
    return IfRes.Ok;
}

// ---- tl-exec build seams (tempo_iface_stub.tl's, answered for the node) ----
// BLOCKHASH: the node's ring of the last 256 block hashes (node/iface.tl
// if_bh_*: import.tl puts each imported head, exec_block_begin block n - 1's
// hash from the header), else the EIP-2935 history contract's slot n % 8191
// in the node state (a resumed replay's first 256 blocks). A hash neither
// holds sets if_bh_miss (the block is unavailable, never executed with a
// made-up hash): evm.tl's state-test stand-in is never used by the node.
fn na_bh_note(env: u64) -> u64 {
    let n = load64(env + TPE_NUMBER);
    if n == 0 {
        return 0;
    }
    return na_bh_put(n - 1, env + TPE_PARENT_HASH);
}

// The node's block-hash ring (node/iface.tl, not checked yet).
// The pipelined builder's executor with deferred sealing (node/import.tl
// imp_b_defer): 1 never answers BLOCKHASH from the history contract's
// storage, whose slots may hold provisional hashes there.
var na_bh_nohist: u64;

fn na_bh_put(n: u64, h32: u64) -> u64 {
    return if_bh_put(n, h32);
}

fn na_bh_get(n: u64, out32: u64) -> u64 {
    return if_bh_get(n, out32);
}

fn tempo_blockhash(d: u64, n: u64) -> u64 {
    let h = na_tw(7);
    if na_bh_get(n, h) == 1 {
        w_from_be(d, h, 0, 32);
        return 1;
    }
    if na_full_state == 1 && na_bh_nohist == 0 {
        let a = na_hist_addr(na_tw(5));
        let k = na_hist_key(na_tw(6), n);
        let v = na_tw(7);
        na_zero32(v);
        if tp_if_sload(a, k, v) == IfRes.Ok && na_iszero32(v) == 0 {
            w_from_be(d, v, 0, 32);
            return 1;
        }
    }
    if_bh_miss = 1;
    w_zero(d);
    return 1;
}

@total fn tempo_precompile_set(addr_w: u64) -> u64 {
    return 2;                      // the L1 list (tempo.tl)
}

@total fn tempo_create_allowed(self_i: u64) -> u64 {
    return 1;
}

// EIP-2935 system write before the txs (reth runs it as a system call; on
// Tempo it is the only state change of an empty block): history contract
// 0x0000F90827F1C53a10cb7A02335B175320002935, slot (number - 1) % 8191 :=
// parent hash. The system address is not touched. Written straight to the
// node state, before any tx can load that slot into state.tl.
fn na_eip2935(env: u64) -> u64 {
    let n = load64(env + TPE_NUMBER);
    if n == 0 {
        return 0;
    }
    let a = na_hist_addr(na_tw(1));
    let k = na_hist_key(na_tw(2), n - 1);
    // The system call changes nothing when the history contract has no code
    // (alloy-evm apply_blockhashes_contract_call; presto's early blocks).
    // Only a node with the full state (na_full_state = 1, set by the node
    // before exec_block_begin) can say the contract is absent; a prestate
    // table answers 'empty' for anything it lacks, so there exec writes and
    // the node reports the root as unavailable.
    if na_full_state == 1 {
        let bal = na_tw(3);
        let ch = na_tw(4);
        @ignore("an unreadable account is not known empty: the general path below runs") if fk_if_account(a, bal, ch) == IfRes.Ok {
            if tp_empty_hash_at(ch) == 1 {
                return 0;
            }
        }
    }
    fk_if_sstore(a, k, env + TPE_PARENT_HASH);
    return 0;
}

// Fork-boundary writes (forks.tl tempo_fork_markers: 0xef markers, the T10
// zone factory, Zone runtime upgrades), every block. Chains starting at a
// fork (devnets) need them on block 1. Absence must be authoritative, so
// only with na_full_state. The fork is tz_tempo (tx_set_tempo of this
// block); gas_tempo is only set when the first tx starts.
fn na_fork_markers() -> u64 {
    if na_full_state == 0 {
        return 0;
    }
    tempo_fork_markers(tz_tempo, na_genesis_fork);
    return 0;
}

// Tempo's end-of-block work arrives as system transactions in the body,
// except, from T8, the CurrentCommittee system call after the transactions
// of every block whose number + 1 is a multiple of the epoch length
// (block.rs apply_current_committee_system_call): setCommitteeMembers(epoch,
// players) from the OnchainDkgOutcome in the header's extra data.
@span(env, TPE_SIZE) fn exec_block_end(env: u64) -> u64 {
    // the block's batched write-back first (tempo.tl tp_bat_end)
    if na_bat_end() != IfRes.Ok {
        return IfRes.Unavailable;
    }
    return na_committee(env);
}

var na_cp: u64;                    // na_leb: read position
var na_ce: u64;                    // na_leb: end
var na_cerr: u64;

// Commonware UInt (LEB128) at na_cp of the n-byte buf, below 2^bits.
@span(buf, n) @pre(bits <= 64) fn na_leb(buf: u64, n: u64, bits: u64) -> u64 {
    let v = 0;
    let sh = 0;
    let i = 0;
    while i < 10 fuel 10 {
        let p = na_cp;
        let e = na_ce;
        if p >= e || p >= n {      // na_ce is the extra data's length; never read past buf
            na_cerr = 1;
            return 0;
        }
        let b = span_ld8(buf, n, p);
        na_cp = p + 1;
        if sh >= bits {
            return na_bad();       // a byte past bits returned above (sh stays below bits)
        }
        if sh + 7 > bits {
            let r = bits - sh;     // below 7 here; b >> r is 0 from r = 8
            if r < 8 && (b >> r) != 0 {
                na_cerr = 1;
                return 0;
            }
        }
        v = v | ((b & 127) << sh);
        if (b & 128) == 0 {
            return v;
        }
        sh = sh + 7;
        i = i + 1;
    }
    na_cerr = 1;
    return 0;
}

// Skips an ordered set of 32-byte keys; returns its length.
@span(buf, l) fn na_keyset(buf: u64, l: u64) -> u64 {
    let n = na_leb(buf, l, 32);
    let p = na_cp;
    if n >= 4294967296 || p >= 281474976710656 {
        return na_bad();           // na_leb(_, _, 32) is below 2^32; na_cp stays near the extra data
    }
    if na_cerr == 0 && p + 32 * n <= na_ce {
        na_cp = p + 32 * n;
        return n;
    }
    na_cerr = 1;
    return 0;
}

// The header's extra data: l is if_extra_len, which import.tl sets with
// if_extra from the decoded header's extra-data field before exec_block_end.
@trusted("if_extra..+if_extra_len is the extra-data field of the header import.tl decoded (both set together, before exec_block_end); halts unless l is that length and a non-empty field has a pointer") @span(return, l) fn na_extra(l: u64) -> u64 {
    if l != if_extra_len { rt_fatal(99); return 0; }
    if l != 0 && if_extra == 0 { rt_fatal(99); return 0; }
    return if_extra;
}

@span(env, TPE_SIZE) fn na_committee(env: u64) -> u64 {
    if fork_before(tz_tempo, Fork.T8) {
        return IfRes.Ok;
    }
    let el = if_epoch_len;
    if el == 0 {
        el = 21600;
    }
    let n = load64(env + TPE_NUMBER);
    if n == 18446744073709551615 {
        return na_bad();           // n + 1 overflows
    }
    if (n + 1) % el != 0 {
        return IfRes.Ok;
    }
    // OnchainDkgOutcome: UInt epoch, Output (32-byte summary, sharing: mode
    // byte (v0), u32 total, UInt coefficient count, 96 bytes each; then the
    // dealers, players and revealed sets), next players, full-DKG bool.
    let len = if_extra_len;
    if len >= 140737488355328 {
        return na_bad();           // the extra data is mapped memory, below 2^47
    }
    let a = na_extra(len);
    na_cp = 0;
    na_ce = len;
    na_cerr = 0;
    let epoch = na_leb(a, len, 64);
    let p = na_cp;
    if p > len {
        return na_bad();           // na_leb stops at na_ce
    }
    na_cp = p + 32 + 5;
    let c = na_leb(a, len, 32);
    let q = na_cp;
    if c >= 4294967296 || q >= 281474976710656 {
        return na_bad();
    }
    na_cp = q + 96 * c;
    if na_cerr != 0 || na_cp > na_ce {
        return IfRes.Unavailable;
    }
    na_keyset(a, len);
    let np = na_keyset(a, len);
    if na_cerr != 0 {
        return IfRes.Unavailable;
    }
    let r = na_cp;
    if np >= 4294967296 {
        return na_bad();           // na_keyset's count is below 2^32
    }
    let kb = 32 * np;
    if kb > r {
        return na_bad();           // na_keyset moved past the np keys
    }
    na_np_committee(epoch, a, r - kb, np);
    return na_write_back();
}

// The CurrentCommittee precompile's state: setCommitteeMembers of epoch
// with the np 32-byte players at a + off, as the system (zero sender)
// writes it, through the raw entry of gen0's module of
// examples/precompiles/current_committee.tl (node/pc_lg_current_committee.tl:
// unmetered, unwarmed stores, from T5 the stale tail cleared first).
@trusted("node/pc.tl's np_init and the generated committee entry: the np 32-byte keys at a + off of the header's extra data, a zeroed np_tw word as the sender") fn na_np_committee(epoch: Epoch, a: u64, off: Off, np: u64) -> u64 {
    np_init();
    let z = np_tw(48);
    hd_zero(z, 32);
    return tlg_current_committee_do_set_committee_members(z, epoch, a + off, np);
}

// Loads addr (word) from the node state into state.tl unless already there.
@total fn na_load(aw: u64) -> u64 {
    sx_slot(aw);                     // tp_miss_acct loads it on first sight
    return IfRes.Ok;
}

// Field positions per type: nonce, gas price / max fee, max priority, gas
// limit, to, value, data, access list (or 99 when absent), auth list.
fn na_exec_tx(tx: u64, sender: u64, env: u64) -> u64 {
    let ty = TxType(na_o(tx));
    let s = na_v(tx);
    if ty == TxType.Tempo {
        return IfRes.Unavailable;       // 0x76 batches: tp_aa_intrinsic exists, the call loop does not
    }
    let fn_ = 0;
    let fgp = 1;
    let fmp = 99;
    let fgl = 2;
    let fto = 3;
    let fv = 4;
    let fd = 5;
    let fal = 99;
    let fau = 99;
    if ty == TxType.Eip2930 {
        fn_ = 1; fgp = 2; fgl = 3; fto = 4; fv = 5; fd = 6; fal = 7;
    } else if ty == TxType.Eip1559 || ty == TxType.Eip7702 {
        fn_ = 1; fmp = 2; fgp = 3; fgl = 4; fto = 5; fv = 6; fd = 7; fal = 8;
        if ty == TxType.Eip7702 {
            fau = 9;
        }
    }
    tx_reset();
    // cleared before the tx's lists are added, so a list past tx.tl's
    // capacity (tx_add_access / tx_add_auth set it) reaches the caller
    evm_unsupported = 0;
    let w = na_tw(0);
    let sw = na_addr(na_tw(1), sender);
    na_load(sw);
    tx_set(TX_SENDER, sw);
    w_set64(w, na_v(fld(s, fn_)));
    tx_set(TX_NONCE, w);
    w_set64(w, na_v(fld(s, fgl)));
    tx_set(TX_GASLIMIT, w);
    na_span(w, fld(s, fgp));
    if ty >= TxType.Eip1559 {
        tx_set(TX_MAX_FEE, w);
        na_span(w, fld(s, fmp));
        tx_set(TX_MAX_PRIORITY, w);
    } else {
        tx_set(TX_GASPRICE, w);
    }
    let tf = fld(s, fto);
    if ty != TxType.Eip7702 && na_p(tf) == 0 {
        w_set64(w, 1);
        tx_set(TX_IS_CREATE, w);
    } else {
        let tw = na_addr(na_tw(2), na_o(tf));
        na_load(tw);
        tx_set(TX_TO, tw);
    }
    tx_set(TX_VALUE, na_span(w, fld(s, fv)));
    let df = fld(s, fd);
    tx_set_data(na_o(df), 0, na_l(df));
    // the chain id: typed field 0; legacy v = 35 + 2 * chain + parity (EIP-155), else none
    let hc = 1;
    if ty == TxType.Legacy {
        let v = na_v(fld(s, 6));
        w_zero(w);
        hc = 0;
        if v >= 35 {
            hc = 1;
            w_set64(w, (v - 35) / 2);
        }
    } else {
        w_set64(w, na_v(fld(s, 0)));
    }
    tx_set(TX_CHAIN, w);
    w_set64(w, hc);
    tx_set(TX_HAS_CHAIN, w);
    w_set64(w, ty);
    tx_set(TX_TYPE, w);
    if fal != 99 {
        let al = fld(s, fal);
        let nal = na_l(al);
        if nal > 65536 {
            return na_bad();         // past the loop's fuel
        }
        let k = 0;
        while k < nal fuel 65536 {
            let it = fld(al, k);
            let aw = na_addr(na_tw(3), na_o(fld(it, 0)));
            na_load(aw);
            let j = tx_add_access(aw);
            let ks = fld(it, 1);
            let nks = na_l(ks);
            if nks > 65536 {
                return na_bad();
            }
            let q = 0;
            while q < nks fuel 65536 {
                tx_add_access_key(j, na_span(na_tw(4), fld(ks, q)));
                q = q + 1;
            }
            k = k + 1;
        }
    }
    if fau != 99 {
        let au = fld(s, fau);
        let nau = na_l(au);
        if nau > 16384 {
            return na_bad();
        }
        let k = 0;
        while k < nau fuel 16384 {
            let it = fld(au, k);
            let nw = na_tw(5);
            w_set64(nw, na_v(fld(it, 2)));
            tx_add_auth(na_span(na_tw(6), fld(it, 0)), na_addr(na_tw(7), na_o(fld(it, 1))), nw, na_span(na_tw(8), fld(it, 3)), na_span(na_tw(9), fld(it, 4)), na_span(na_tw(13), fld(it, 5)));
            k = k + 1;
        }
    }
    na_load(ev_env + 32 * ENV_COINBASE);
    let r = tx_run();
    if evm_unsupported != 0 {
        return IfRes.Unavailable;
    }
    na_txerr = r;
    if r != TxErr.None {
        return IfRes.Invalid;
    }
    if tz_vonly == 1 {
        return IfRes.Ok;
    }
    if_success = tz_status == EvStatus.Ok;
    if_gas_used = tz_gas_used;
    // Receipt-form RLP log list (logs.tl; tx_run already ran lg_sync).
    if_logs_len = lg_rlp();
    if_logs = lg_out;
    return na_write_back();
}

// The block's batched write-back (tempo.tl tp_bat_end), and the tx's effects
// back to the node state (tempo.tl tp_write_back: deletions via
// state_destroy first, then live accounts and changed slots).
fn na_bat_end() -> u64 {
    return tp_bat_end();
}

fn na_write_back() -> u64 {
    return tp_write_back();
}
