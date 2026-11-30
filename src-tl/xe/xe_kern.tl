// xe_kern.tl: the xe engine's serial execution kernel for the admitted
// TIP-20 transfer shape (docs/engine/xe_kernel_shape.md): one 0x76
// transaction on the expiring nonce, the payer the sender, one call
// transfer(to, amount) or transferWithMemo(to, amount, memo) into a TIP-20,
// its fee in a named USD TIP-20. It is
// node/handler_ft.tl's lanes (hd_ftf_resolve, hd_ftn_mark, hd_ftf_pre,
// hd_ftt_call, hd_ftf_post) over struct-of-arrays state instead of the
// state.tl entries: every slot is a cell found by an account index, a token
// id or the replay hash, never a keccak of its key.
//
// State (one shared mapping of XE_BYTES, mapped before any fork):
//   balances  XE_NTOK columns of XE_MAXA cells, 16 bytes each: the balance
//             of account idx in token t as a u128 (lo, hi). TIP-20 balances
//             are u256 in storage; an account any of whose balances needs
//             more than 128 bits carries XF_WIDE and takes the generic path.
//   flags     XE_MAXA bytes: XF_POLICY (a TIP-403 receive policy is set for
//             the account), XF_SLOW (the account needs the generic path: it
//             has code, a retired root key, is a precompile, a TIP-20, the
//             fee manager, a reserved or virtual address), XF_WIDE.
//   ring      XE_RN (3,000,000) 32-byte replay hashes: NonceManager's
//             expiring_nonce_ring, zero = empty.
//   seen      XE_SCAP 8-byte cells, open addressing with linear probing
//             and backward-shift deletion: expiring_nonce_seen's keys. A
//             cell is tag << 22 | (pos + 1), 0 = empty: tag the high 42
//             bits of the hash's first 8 bytes (little-endian; its low 23
//             bits are the home cell), pos the ring slot holding the whole
//             hash (every live cell's pos holds its hash: the ring slot is
//             written before the cell and the cell deleted before the slot
//             is reused). XE_RN + 1 < 2^22, so pos + 1 fits.
//   exp       XE_RN u64 expiries by ring slot: exp[pos] is the stored
//             expiring_nonce_seen value of the hash whose cell names pos
//             (unread for a slot no cell names). Read only for the replay
//             check and at eviction, never on a probe; a backward shift
//             moves cells, not expiries. A hash in two ring slots (reused
//             once its expiry passed: docs/engine/xe_parallel.md item 7)
//             has one cell, naming the newest slot: evicting either slot
//             finds it and is checked against the newest slot's expiry.
//   misc      ring pointer, block time, base fee, block gas limit, the fee
//             manager's index, the parts mask, per-token config and the fee
//             manager's collected fees per token.
//
// A transaction is admission's decoded record (XR, src-tl/xe/xe_rec.tl,
// linked before this file; xe_tx's comment), read where admission's pool
// slab holds it: the slab is the kernel's record array, a block a u32 ref
// array into it (the record at slab + XR_SZ * ref), and the kernel never
// writes a record. Each transaction's outcome goes to its result cell
// (XE_RES bytes, one per block position). The kernel does every check
// first, reading only, and writes only once the outcome is known: an
// invalid transaction or one that needs the generic path (XeStat.Slow) leaves
// the state untouched, so the generic handler can run it from the start.
// No allocation per transaction; no hashing.

@deterministic;

const XE_NTOK = 4;
const XE_MAXA = 2097152;          // accounts
const XE_COLB = 33554432;         // XE_MAXA * 16: one token's column
const XE_FLG = 134217728;         // XE_NTOK * XE_COLB
const XE_RING = 136314880;        // XE_FLG + XE_MAXA
const XE_RN = 3000000;            // ring slots from T11
const XE_SEEN = 232783872;        // XE_RING + 96468992 (XE_RN * 32 rounded up to 2 MiB)
const XE_SCAP = 8388608;          // seen cells (2^23): at most XE_RN live, load <= 0.36
const XE_SMASK = 8388607;
const XE_PMASK = 4194303;         // a cell's pos + 1 (22 bits)
const XE_EXP = 299892736;         // XE_SEEN + XE_SCAP * 8 (64 MiB)
const XE_MISC = 325058560;        // XE_EXP + 25165824 (XE_RN * 8 rounded up to 2 MiB)
const XE_BYTES = 327155712;       // XE_MISC + 2 MiB: 156 huge pages

// misc words (byte offsets from XE_MISC)
const XM_PTR = 0;                 // expiring_nonce_ring_ptr
const XM_NOW = 8;                 // block timestamp (s)
field XM_NOW: Timestamp;
const XM_BASEFEE = 16;
field XM_BASEFEE: GasPrice;
const XM_GASLIM = 24;             // block gas limit
field XM_GASLIM: Gas;
const XM_FM = 32;                 // the fee manager's account index
const XM_PARTS = 40;              // XP_* bits (all three in production)
const XM_CFG = 64;                // + 8 * t: token t's XC_* bits
const XM_COLL = 128;              // + 16 * t: collected_fees[coinbase][t], u128
const XM_STAT = 256;              // + 8 * s: transactions per status
// the seen probes' off-path words (xe_tx1, below the hot probes)
const XM_SRUN = 384;              // transactions whose probe read XE_SK cells: xe_tx1 finished them
const XM_SPEND = 392;             // what xe_tx left for xe_tx1: 0, XE_SP_RETRY or XE_SP_DEFER
const XM_SDEL = 400;              // XE_SP_DEFER: the shift to finish, (hole + 1) | j << 32, or 0
const XM_SPUTP = 408;             // XE_SP_DEFER: the insert to do: its ring slot
const XM_SPUTX = 416;             //   and its expiry
const XM_SHINT = 424;             // 1 while xe_tx1 runs a transaction again with the exact cells:
const XM_SHH = 432;               //   its hash's (cell + 1, 0 absent)
const XM_SHR = 440;               //   the ring slot's hash's

const XC_PLAIN = 1;   // transfer: initialized, not paused, unbound in the registry, legacy policy 1 (allow all)
const XC_FEE = 2;     // fee token: a USD TIP-20, not paused, and the coinbase's validator token (no AMM)

const XF_POLICY = 1;
const XF_SLOW = 2;
const XF_WIDE = 4;

const XP_FEE = 1;
const XP_XFER = 2;
const XP_NONCE = 4;

// statuses (a result cell's low 8 bits)
enum XeStat {
    Ok, // executed, the call succeeded
    Revert, // executed (nonce marked, fee charged), the call reverted: InsufficientBalance
    InvPrice, // invalid: priority fee above max fee, or max fee below the base fee
    InvGas, // invalid: gas limit above the block's or the cap, or below intrinsic / floor
    InvTime, // invalid: valid_before <= now, or more than 300 s ahead
    InvFee, // invalid: the payer's fee-token balance is below gas_limit * max_fee
    InvReplay, // invalid: seen[hash] > now
    InvRing, // invalid: the ring slot's hash has not expired (ring full)
    Slow, // not this kernel's case: nothing written, run the generic path
}
const XE_NSTAT = 9;

const XE_RES = 8;         // a result cell: status | gas used << 8
const XE_WS_TX = 192;     // write-set bytes a transaction may add, at most
const XE_BATCH = 256;     // records a batch
const XE_WSB = 49152;     // XE_BATCH * XE_WS_TX
const XE_WSL_TX = 48960;  // XE_WSB - XE_WS_TX: the last offset a transaction may start at
const XE_WSL_E = 49120;   // XE_WSB - 32: the last entry
const XE_WSL_CL = 48832;  // XE_WSB - 320: the last offset xe_close may start at

// write-set entry kinds (32-byte entries; XwKind.Nonce is followed by the new
// hash, then the evicted one when bit 8 of its first word is set)
enum XwKind {
    Bal = 1, // tok << 8 | idx << 32; lo; hi; 0
    Nonce, // evicted << 8 | pos << 32; expiry; 0; 0
    Coll, // tok << 8; lo; hi; 0 (block close)
    Ptr, // 0; ring pointer; 0; 0 (block close)
    // xe_par.tl's entries:
    Ring, // pos << 32 | kind; 0; 0; 0; then the hash
    Seen, // kind; expiry; 0; 0; then the hash
}

const XE_SCALE = 1000000000000;   // TEMPO_GAS_PRICE_SCALING_FACTOR: gas * price / 1e12 = token units
const XE_TXCAP = 30000000;        // TEMPO_T1_TX_GAS_LIMIT_CAP
const XE_WINDOW = 300;            // MAX_EXPIRY_SECS from T11
const XE_MARGIN = 4401;           // the lane's margin: cold SLOAD 2100 + SSTORE stipend 2300 + 1
const XE_U64 = 18446744073709551615;

// The record's flags (XR's, xe_rec.tl). The kernel runs a record whose
// flags have XR_F_HOT, XR_F_SENDER and XR_F_ADMIT, no refusal code, bits 3
// and 28-31 clear (XE_XF_MASK, XE_XF_WANT), and as the kind (bits 4-7)
// XR_K_TRANSFER, transfer(to, amount) (selector 0xa9059cbb, 68 bytes of
// calldata), or XR_K_MEMO, transferWithMemo(to, amount, memo) (selector
// 0x95777d59, 100 bytes): the same reads, writes, checks and order, 30 more
// gas of input (4 words) and, on success, its TransferWithMemo LOG4 after
// Transfer. The memo's bytes are not read here: no state depends on them;
// the receipt builder takes them (TransferWithMemo's third topic, the
// bloom) from the raw transaction. Bits 16-27 (the calldata's offset) are
// the sealer's. Any other record is XeStat.Slow. The hot shape (XR_F_HOT)
// already holds the amount below 2^128, the fees below 2^64 and a plain
// secp256k1 signature; a valid_after (line 1) is XeStat.Slow too.
const XE_XF_MASK = 4026597135;   // 0xf000ff0f: flags bits 0-3, 8-15 (the refusal), 28-31
const XE_XF_WANT = 7;            // XR_F_HOT | XR_F_SENDER | XR_F_ADMIT
// transferWithMemo's input words (4 x 30) and TransferWithMemo(from, to,
// amount, memo): 4 topics, 32 data bytes (375 + 4 * 375 + 8 * 32)
const XE_MEMO_IN = 120;
const XE_MEMO_LOG = 2131;

// The call's gas (node/handler_ft.tl hd_ftt_call, T12+, outside zones):
// input 90 (3 words), is_initialized's warm account read 100, the token's
// paused, the registry's token_transfer_policies[token] and the token's
// slot 7 (warm 100 each when the token is the fee token, whose lane read
// them; else cold 2100), the keychain's TLOAD 100, receive_policies[to]
// (cold 2100), balances[from] (warm when it is the fee token's payer slot)
// and its SSTORE, balances[to] (cold) and its SSTORE, and LOG3 with 32 data
// bytes (375 + 3 * 375 + 8 * 32 = 1756). transferWithMemo (XR_K_MEMO):
// input 120 (4 words) instead of 90, and after Transfer its LOG4 (2131).
@total @pre(same <= 1) fn xe_cfg_gas(same: u64) -> Gas {
    if same == 1 {
        return 300;
    }
    return 6300;
}

// SSTORE of val over cur, orig the slot's value at the transaction's start
// (EIP-2200 with Tempo's T7 table, as hd_ftt_sg): 100 when unchanged or
// already dirty, 2900 for a clean nonzero slot. (A clean zero slot is the
// 0 -> x TIP-1060 credit case: XeStat.Slow before this. The refunds of that
// table are all 0 on the cases the kernel runs.)
@total @pre(eqcv <= 1 && eqoc <= 1) fn xe_sst_gas(eqcv: u64, eqoc: u64) -> Gas {
    if eqcv == 1 || eqoc == 0 {
        return 100;
    }
    return 2900;
}

// ceil(g * p / 1e12) when g * p + 1e12 - 1 fits a u64 (hd_spend's fast
// path), else XE_U64 (the caller takes the generic path).
@total fn xe_spend(g: u64, p: u64) -> u64 {
    if mulhi(g, p) != 0 {
        return XE_U64;
    }
    let x = wmul(g, p);
    if x > XE_U64 - (XE_SCALE - 1) {
        return XE_U64;
    }
    return (x + (XE_SCALE - 1)) / XE_SCALE;
}

// The 32 bytes at a and at b are equal.
@total @span(a, 32, b, 32) fn xe_eq32(a: u64, b: u64) -> u64 {
    if load64(a) != load64(b) || load64(a + 8) != load64(b + 8) || load64(a + 16) != load64(b + 16) || load64(a + 24) != load64(b + 24) {
        return 0;
    }
    return 1;
}

@total @span(a, 32) fn xe_zero32(a: u64) -> u64 {
    if (load64(a) | load64(a + 8) | load64(a + 16) | load64(a + 24)) == 0 {
        return 1;
    }
    return 0;
}

// The seen cell holding hash h (its 32 bytes at h): the cell index + 1, or
// 0 when absent.
@halts("unreviewed") @span(m, XE_BYTES, h, 32) fn xe_seen_find(m: u64, h: u64) -> u64 {
    let h0 = load64(h);
    let tag = h0 >> 22;
    let i = tag & XE_SMASK;
    let n = 0;
    while n < XE_SCAP fuel XE_SCAP {
        let cw = load64(m + XE_SEEN + 8 * i);
        if cw == 0 {
            return 0;
        }
        if (cw >> 22) == tag {
            let pos = wsub(cw & XE_PMASK, 1);
            if pos < XE_RN {
                if xe_eq32(m + XE_RING + 32 * pos, h) == 1 {
                    return i + 1;
                }
            }
        }
        i = (i + 1) & XE_SMASK;
        n = n + 1;
    }
    rt_fatal(91);                    // a full table: at most XE_RN of XE_SCAP cells are live
    return 0;
}

// The expiry of the hash seen cell i names: exp[pos], 0 for an empty cell.
@total @span(m, XE_BYTES) @pre(i < XE_SCAP) fn xe_seen_exp(m: u64, i: u64) -> u64 {
    let pos = wsub(load64(m + XE_SEEN + 8 * i) & XE_PMASK, 1);
    if pos >= XE_RN {
        return 0;
    }
    return load64(m + XE_EXP + 8 * pos);
}

// Delete seen cell i (backward shift: a later cell of the run moves into
// the hole when its home is not between the hole and it).
@total @span(m, XE_BYTES) @pre(i < XE_SCAP) fn xe_seen_del(m: u64, i: u64) -> u64 {
    return xe_seen_drun(m, i, (i + 1) & XE_SMASK);
}

// The backward shift from the hole at cell hole with cell j next, to the
// run's empty cell (xe_seen_del's, or the rest of one xe_seen_kdel
// stopped).
@halts("unreviewed") @span(m, XE_BYTES) @pre(h0 < XE_SCAP && j0 < XE_SCAP) fn xe_seen_drun(m: u64, h0: u64, j0: u64) -> u64 {
    let hole = h0;
    let j = j0;
    let n = 0;
    while n < XE_SCAP fuel XE_SCAP {
        let cw = load64(m + XE_SEEN + 8 * j);
        if cw == 0 {
            store64(m + XE_SEEN + 8 * (hole & XE_SMASK), 0);
            return 0;
        }
        let home = (cw >> 22) & XE_SMASK;
        if (wsub(j, home) & XE_SMASK) >= (wsub(j, hole) & XE_SMASK) {
            store64(m + XE_SEEN + 8 * (hole & XE_SMASK), cw);
            hole = j;
        }
        j = (j + 1) & XE_SMASK;
        n = n + 1;
    }
    rt_fatal(91);
    return 0;
}

// seen[h] = ex (ex != 0) with its hash at ring slot pos: the existing cell
// updated to name pos (a hash reused while still in an older slot keeps
// one cell, naming the newest slot), or the first empty cell of its run
// taken; exp[pos] = ex.
@halts("unreviewed") @span(m, XE_BYTES, h, 32) @pre(pos < XE_RN) fn xe_seen_put(m: u64, h: u64, pos: u64, ex: u64) -> u64 {
    let h0 = load64(h);
    let tag = h0 >> 22;
    let i = tag & XE_SMASK;
    let n = 0;
    while n < XE_SCAP fuel XE_SCAP {
        let c = m + XE_SEEN + 8 * i;
        let cw = load64(c);
        let found = 0;
        if cw == 0 {
            found = 1;
        } else if (cw >> 22) == tag {
            let p = wsub(cw & XE_PMASK, 1);
            if p < XE_RN {
                found = xe_eq32(m + XE_RING + 32 * p, h);
            }
        }
        if found == 1 {
            store64(c, (h0 & 18446744073705357312) | (pos + 1));
            store64(m + XE_EXP + 8 * pos, ex);
            return 0;
        }
        i = (i + 1) & XE_SMASK;
        n = n + 1;
    }
    rt_fatal(91);
    return 0;
}

// ---- the hot probes: xe_tx's, at most XE_SK cells each ----
//
// xe_seen_find, xe_seen_put and xe_seen_del above follow a run to its end
// (the node's loader and its generic path's marks, the parallel kernel,
// the tests). xe_tx probes through the capped twins below instead, which
// read at most XE_SK (32) cells, so they and xe_tx have proven static
// bounds (@insns, no @cost). The table holds at most XE_RN (3,000,000)
// live cells of XE_SCAP (2^23): load a = 0.358. With linear probing a
// lookup reads 1.28 cells on average when the hash is there and 1.71 when
// it is not (1/2 (1 + 1/(1 - a)) and 1/2 (1 + 1/(1 - a)^2)), and the
// chance that the k cells from a random home are all occupied (a probe
// that reads k cells without resolving) is, in the Poisson model of
// linear probing at that load (keys carried past a cell: Q' = max(0, Q +
// Poisson(a) - 1); a cell is occupied when Q + its arrivals >= 1),
// 5.0e-3 for k = 8, 1.1e-4 for 16, 9.2e-8 for 32, 1.1e-10 for 48 and
// 1.6e-13 for 64. At 32, with about three probes a transaction, that is
// about one transaction in 3.6 million. xe_seen_kdel's shift reads at most
// XE_SKD (24) cells past the deleted one: the 24 cells after an occupied
// cell are all occupied with chance 5.3e-6 in the same model (1.7e-7 for
// 32), about one transaction in 190,000, which xe_tx1 finishes as below.
// Hashes ground to one home can still build a longer run, and the tests build them on purpose, so a
// probe that reaches XE_SK cells never answers anything: xe_tx stops
// there and its caller, xe_tx1, finishes the transaction exactly, off the
// budgeted path, counting it in XM_SRUN:
//   a lookup  (xe_seen_kfind's XE_SRUN, nothing written yet): xe_tx
//             returns with XE_SP_RETRY; xe_tx1 finds both hashes' cells
//             with xe_seen_find and runs it again with them (XM_SHINT)
//   a delete  (xe_seen_kdel stopped mid-shift) or an insert
//             (xe_seen_kput's XE_SRUN, nothing written): xe_tx does every
//             other write and returns with XE_SP_DEFER; xe_tx1 finishes
//             the shift (xe_seen_drun), then inserts (xe_seen_put)
// So results, state and write sets are exactly the uncapped kernel's,
// and the parallel kernel (src-tl/xe/xe_par.tl, whose serial twin is
// xe_batch) still matches it. tests/xe_kern (xe_kernbench 1, case 21)
// plants runs longer than XE_SK at a transaction's hashes.

const XE_SK = 32;                 // cells a hot lookup or insert reads at most
const XE_SKD = 24;                // cells xe_seen_kdel's shift reads at most (its comment)
const XE_SRUN = 18446744073709551615;   // xe_seen_kfind / kput: XE_SK occupied cells, unresolved
const XE_SP_RETRY = 1;            // XM_SPEND: run it again with the exact cells
const XE_SP_DEFER = 2;            // XM_SPEND: finish the shift and the insert

// xe_seen_find within XE_SK cells: the cell holding hash h + 1; when
// absent, XE_SCAP + 1 + the empty cell the probe stopped at (where
// xe_seen_kput would insert it: xe_tx inserts there itself when no shift
// came near, xe_seen_near); or XE_SRUN when the XE_SK cells from its home
// hold other hashes.
// Budget: the static bound rounded up, the largest over the builds that
// link it (at 49cb677b's compiler: 1,407 in the kernel bench and tests,
// 2,239 in the node's and the offline builder's: XE_SK cells, ~44-70 each,
// a tag match on every one, its one callee xe_eq32 42; 2,978 / 3,298
// before 13034ada's codegen). Cost-model target ~60 (1.3-1.7 cells).
@insns(2250) @total @span(m, XE_BYTES, h, 32) fn xe_seen_kfind(m: u64, h: u64) -> u64 {
    let h0 = load64(h);
    let tag = h0 >> 22;
    let i = tag & XE_SMASK;
    let n = 0;
    while n < XE_SK fuel XE_SK {
        let cw = load64(m + XE_SEEN + 8 * i);
        if cw == 0 {
            return XE_SCAP + 1 + i;
        }
        if (cw >> 22) == tag {
            let pos = wsub(cw & XE_PMASK, 1);
            if pos < XE_RN {
                if xe_eq32(m + XE_RING + 32 * pos, h) == 1 {
                    return i + 1;
                }
            }
        }
        i = (i + 1) & XE_SMASK;
        n = n + 1;
    }
    return XE_SRUN;
}

// A lookup that stopped at the empty cell e read cells e - XE_SK + 1 to
// e at most, and xe_seen_kdel's shift from the deleted cell oldc - 1
// writes cells oldc - 1 to oldc - 1 + XE_SK - 1 at most: 1 when the two
// ranges are apart (oldc 0 or past XE_SCAP: nothing deleted), so the cells
// the lookup read are as it read them: none holds the hash, e is empty,
// and xe_seen_kput would insert at e, which xe_tx then does itself; else
// 0 (xe_seen_kput probes again). The ring slot written since names no cell
// left: its old hash's cell was oldc - 1, outside those cells.
@total fn xe_seen_near(e: u64, oldc: u64) -> u64 {
    let d = wsub(oldc, 1);
    if d >= XE_SCAP || (wsub(e, d) & XE_SMASK) > 2 * XE_SK {
        return 1;
    }
    return 0;
}

// xe_seen_put within XE_SK cells: 0 when done, or XE_SRUN with nothing
// written when the XE_SK cells from its home hold other hashes.
// Budget: the static bound rounded up (at 49cb677b: 1,670 in the kernel
// bench, 2,379 in the node's: XE_SK cells, ~52-74 each; 3,654 / 4,038
// before 13034ada). Target ~60.
@insns(2390) @total @span(m, XE_BYTES, h, 32) @pre(pos < XE_RN) fn xe_seen_kput(m: u64, h: u64, pos: u64, ex: u64) -> u64 {
    let h0 = load64(h);
    let tag = h0 >> 22;
    let i = tag & XE_SMASK;
    let n = 0;
    while n < XE_SK fuel XE_SK {
        let c = m + XE_SEEN + 8 * i;
        let cw = load64(c);
        let found = 0;
        if cw == 0 {
            found = 1;
        } else if (cw >> 22) == tag {
            let p = wsub(cw & XE_PMASK, 1);
            if p < XE_RN {
                found = xe_eq32(m + XE_RING + 32 * p, h);
            }
        }
        if found == 1 {
            store64(c, (h0 & 18446744073705357312) | (pos + 1));
            store64(m + XE_EXP + 8 * pos, ex);
            return 0;
        }
        i = (i + 1) & XE_SMASK;
        n = n + 1;
    }
    return XE_SRUN;
}

// xe_seen_del's first XE_SKD steps: 0 when the shift reached the run's
// empty cell, else where it stopped, (hole + 1) | j << 32, for
// xe_seen_drun to finish (until then the run is mid-shift: nothing may
// probe it). The step has no branch on the cells but the run's end (the
// one the loop exits on): a shift at a cell's home is the data-dependent
// branch probes mispredict most, so each step writes the cell to the hole
// whether or not it moves, and the hole follows it when it does.
// Budget: the static bound rounded up (1,378 in the node's xe builds,
// 1,066 in the kernel bench: XE_SKD cells, 45-57 each; 1,504 /
// 1,088 at XE_SK cells with the branch). Target ~40 (the run past a cell
// is ~0.7 cells).
@insns(1400) @total @span(m, XE_BYTES) @pre(i < XE_SCAP) fn xe_seen_kdel(m: u64, i: u64) -> u64 {
    let hole = i;
    let j = (i + 1) & XE_SMASK;
    let n = 0;
    while n < XE_SKD fuel XE_SKD {
        let cw = load64(m + XE_SEEN + 8 * j);
        if cw == 0 {
            store64(m + XE_SEEN + 8 * (hole & XE_SMASK), 0);
            return 0;
        }
        // the shift without a branch on its data: cw goes to the hole
        // either way (when it stays, the hole is written again later: by
        // the next cell that moves, the final 0, or xe_seen_drun), and the
        // hole moves to j when cw's home is not between the hole and j
        let home = (cw >> 22) & XE_SMASK;
        let mv = (wsub(j, home) & XE_SMASK) >= (wsub(j, hole) & XE_SMASK);
        store64(m + XE_SEEN + 8 * (hole & XE_SMASK), cw);
        hole = hole ^ ((hole ^ j) & wsub(0, mv));
        j = (j + 1) & XE_SMASK;
        n = n + 1;
    }
    return ((hole & XE_SMASK) + 1) | (j << 32);
}

// A lookup that read XE_SK cells: the exact answer xe_tx1 left at misc
// word o (XM_SHH, XM_SHR) while it runs the transaction again, else
// XE_SRUN.
@insns(30) @halts("unreviewed") @span(m, XE_BYTES) @pre(o <= 504) fn xe_seen_hint(m: u64, o: u64) -> u64 {
    if load64(m + XE_MISC + XM_SHINT) == 0 {
        return XE_SRUN;
    }
    let c = load64(m + XE_MISC + o);
    if c > XE_SCAP {
        rt_fatal(89);                // xe_tx1 leaves a cell + 1 or 0
        return XE_SRUN;
    }
    return c;
}

// xe_tx stops at a lookup's XE_SRUN with nothing written: xe_tx1 runs it
// again. Returns wo.
@total @span(m, XE_BYTES) fn xe_seen_retry(m: u64, wo: u64) -> u64 {
    store64(m + XE_MISC + XM_SPEND, XE_SP_RETRY);
    return wo;
}

// xe_tx leaves the shift dr (xe_seen_kdel's state, 0 for none) and the
// insert of the hash in ring slot ptr with expiry ex to xe_tx1.
@total @span(m, XE_BYTES) @pre(ptr < XE_RN) fn xe_seen_defer(m: u64, dr: u64, ptr: u64, ex: u64) -> u64 {
    let mi = m + XE_MISC;
    store64(mi + XM_SDEL, dr);
    store64(mi + XM_SPUTP, ptr);
    store64(mi + XM_SPUTX, ex);
    store64(mi + XM_SPEND, XE_SP_DEFER);
    return 0;
}

// ---- seen-table queries for the parallel kernel (xe_par.tl), which
// partitions the cells by home; the layout stays behind these ----

// The cell a hash whose first word is h0 probes first (its home).
@total fn xe_seen_home(h0: u64) -> u64 {
    return (h0 >> 22) & XE_SMASK;
}

// seen[h] (the expiry exp[pos] its cell names; 0 when absent).
@total @span(m, XE_BYTES, h, 32) fn xe_seen_val(m: u64, h: u64) -> u64 {
    let c = xe_seen_find(m, h);
    if c == 0 || c > XE_SCAP {
        return 0;
    }
    return xe_seen_exp(m, c - 1);
}

// The first empty cell from cell i on, below lim (lim when there is none):
// a find, put or delete of a hash homed at i touches only cells from i to
// that one (linear probing, backward-shift deletion).
@total @span(m, XE_BYTES) fn xe_seen_run(m: u64, i: u64, lim: u64) -> u64 {
    let c = i;
    while c < lim && c < XE_SCAP fuel XE_SCAP {
        if load64(m + XE_SEEN + 8 * c) == 0 {
            return c;
        }
        c = c + 1;
    }
    return lim;
}

// Cell i's ring slot + 1 (the slot holding its whole hash), 0 when empty.
@total @span(m, XE_BYTES) fn xe_seen_slot(m: u64, i: u64) -> u64 {
    if i >= XE_SCAP {
        return 0;
    }
    return load64(m + XE_SEEN + 8 * i) & XE_PMASK;
}

// Prefetch the cells a lookup of a hash whose first word is h0 starts at.
@total @span(m, XE_BYTES) fn xe_pf_seen(m: u64, h0: u64) -> u64 {
    let c = m + XE_SEEN + 8 * xe_seen_home(h0);
    prefetch(c);
    prefetch(c + 24);
    return 0;
}

// The transaction's result cell: status | gas used << 8. (The fee charged
// follows from the gas, the record and the block: xe_res_fee.) For XeStat.Slow
// the gas field is instead which case sent it to the generic path (the
// node's xe_why reports 100 + it; nothing reads gas from an XeStat.Slow cell).
// The record, fee and call checks store their group's first code (1, 6,
// 10), which xe_slow_rec, xe_slow_fee and xe_slow_xfer refine from the
// same inputs outside xe_tx (src-tl/xe/xe_nb.tl xe_slow_case), keeping
// xe_tx's static bound:
//    1 an index or token column past the kernel's (XE_MAXA, XE_NTOK)
//    2 the XR flags (not hot, sender recovered and admitted)
//    3 the call's kind (not transfer or transferWithMemo)
//    4 the sender is the recipient     5 a valid_after
//    6 the fee spend: gas limit x max fee or x price past u64, or zero
//    7 the fee token's config lacks XC_FEE (not USD, paused, bound in the
//      registry, policy not 1, or not the coinbase's validator token)
//    8 the payer is XF_SLOW (code, a retired root key, a precompile, a
//      TIP-20, a fixed contract, virtual)     9 the payer is XF_WIDE
//   10 the token's config lacks XC_PLAIN (uninitialized, paused, bound in
//      the registry, policy not 1)
//   11 the recipient is XF_SLOW   12 the recipient has a receive policy
//      (XF_POLICY)   13 the recipient is XF_WIDE
//   14 the sender is XF_SLOW in the call (the fee part off)   15 XF_WIDE
//   16 TIP-1060: balances[from] becomes zero (or was zero)
//   17 TIP-1060: balances[to] goes from zero to nonzero
//   18 balances[to] past 2^128
//   19 the gas left could run out (the generic path meters it)
//   20 the fee manager's balance or collected_fees past 2^128
@total @span(res, XE_RES) @pre(gas <= XE_TXCAP) fn xe_out(res: u64, st: XeStat, gas: u64) -> XeStat {
    store64(res, st | (gas << 8));
    return st;
}

// The fee the transaction of record r (XR) with result cell c was charged,
// on state m with the block's base fee still in its misc words:
// ceil(gas used * price / 1e12), price = min(max fee, base fee + priority
// fee) (xe_tx's); 0 when it paid nothing (invalid, XeStat.Slow) or the fee
// part is off.
@total @span(m, XE_BYTES, r, XR_SZ) fn xe_res_fee(m: u64, r: u64, c: u64) -> u64 {
    let st = c & 255;
    if (st != XeStat.Ok && st != XeStat.Revert) || (load64(m + XE_MISC + XM_PARTS) & XP_FEE) == 0 {
        return 0;
    }
    let maxf = load64(r + XR_MAXFEE);
    let prio = load64(r + XR_PRIO);
    let bf = load64(m + XE_MISC + XM_BASEFEE);
    let price = maxf;
    if prio <= maxf && bf <= maxf - prio {
        price = bf + prio;
    }
    let f = xe_spend(c >> 8, price);
    if f == XE_U64 {
        return 0;
    }
    return f;
}

// Ref i of the n u32 refs (little-endian) at refs.
@total @span(refs, n * 4) @pre(i < n) fn xe_ref(refs: u64, n: u64, i: u64) -> u64 {
    if i + 1 < n {
        return load64(refs + 4 * i) & 4294967295;
    }
    if i > 0 {
        let k = i - 1;
        if k + 1 < n {
            return load64(refs + 4 * k) >> 32;
        }
    }
    return load8(refs) | (load8(refs + 1) << 8) | (load8(refs + 2) << 16) | (load8(refs + 3) << 24);
}

@total @span(m, XE_BYTES) @pre(st < XE_NSTAT) fn xe_count(m: u64, st: XeStat) -> u64 {
    let a = m + XE_MISC + XM_STAT + 8 * st;
    store64(a, wadd(load64(a), 1));
    return 0;
}

// Status st with nothing written.
@total @span(m, XE_BYTES, res, XE_RES) @pre(st < XE_NSTAT) fn xe_none(m: u64, res: u64, st: XeStat) -> u64 {
    xe_count(m, st);
    return xe_out(res, st, 0);
}

// XeStat.Slow with its case (xe_out's list) in the gas field.
@total @span(m, XE_BYTES, res, XE_RES) @pre(sub <= 20) fn xe_slow(m: u64, res: u64, sub: u64) -> u64 {
    xe_count(m, XeStat.Slow);
    return xe_out(res, XeStat.Slow, sub);
}

// The case of xe_tx's first refusal (the record's fields).
@total fn xe_slow_rec(s: u64, t: u64, tok: u64, ftk: u64, xf: u64, kind: u64) -> u64 {
    if s >= XE_MAXA || t >= XE_MAXA || tok >= XE_NTOK || ftk >= XE_NTOK {
        return 1;
    }
    if (xf & XE_XF_MASK) != XE_XF_WANT {
        return 2;
    }
    if kind != XR_K_TRANSFER && kind != XR_K_MEMO {
        return 3;
    }
    if s == t {
        return 4;
    }
    return 5;
}

// The fee part's (payer flags fs).
@total fn xe_slow_fee(maxw: u64, coll: u64, cfg_f: u64, fs: u64) -> u64 {
    if maxw == XE_U64 || maxw == 0 || coll == 0 {
        return 6;
    }
    if (cfg_f & XC_FEE) == 0 {
        return 7;
    }
    if (fs & XF_SLOW) != 0 {
        return 8;
    }
    return 9;
}

// The call's (token config cfg_t, recipient flags ft, sender flags fs).
@total fn xe_slow_xfer(cfg_t: u64, ft: u64, fs: u64) -> u64 {
    if (cfg_t & XC_PLAIN) == 0 {
        return 10;
    }
    if (ft & XF_SLOW) != 0 {
        return 11;
    }
    if (ft & XF_POLICY) != 0 {
        return 12;
    }
    if ft != 0 {
        return 13;
    }
    if (fs & XF_SLOW) != 0 {
        return 14;
    }
    return 15;
}

// One write-set entry (four words) at w + wo.
@total @span(w, XE_WSB) @pre(wo <= XE_WSL_E) fn xe_ws4(w: u64, wo: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let e = w + wo;
    store64(e, a);
    store64(e + 8, b);
    store64(e + 16, c);
    store64(e + 24, d);
    return 0;
}

// One write-set balance entry at w + wo.
@total @span(w, XE_WSB) @pre(wo <= XE_WSL_E && tok < XE_NTOK && idx < XE_MAXA) fn xe_ws_bal(w: u64, wo: u64, tok: u64, idx: u64, lo: u64, hi: u64) -> u64 {
    let e = w + wo;
    store64(e, XwKind.Bal | (tok << 8) | (idx << 32));
    store64(e + 8, lo);
    store64(e + 16, hi);
    store64(e + 24, 0);
    return 0;
}

// One transaction: the record (XR) at r, the state at m, its result cell
// at res, its write set appended at w + wo; returns the new write-set
// offset (wo + at most XE_WS_TX). Its status and gas used go to the result
// cell (xe_out); nothing is written into the record.
//
// What it reads of the record (xe_rec.tl's fields):
//   line 0  sender_idx, recip_idx (the sender pays: no sponsor); token_col
//           and fee_col, the balance columns, which are the kernel's token
//           ids (admission's column numbering is the kernel's: a column at
//           or past XE_NTOK, XR_NOCOL included, is XeStat.Slow); the flags
//           (XE_XF_MASK above, the kind); gas limit, valid_before, max fee
//           and priority fee per gas, the amount (u128)
//   line 1  intrinsic gas (the front worker's: 21000 + 16 per nonzero and
//           4 per zero calldata byte + 13000 for the expiring nonce, or the
//           EIP-7623 floor 21000 + 10 per token when that is more), and
//           valid_after (nonzero: XeStat.Slow)
//   line 2  the replay hash (keccak256(0x76 || signing payload || sender))
// No floor here: the floor can't bind on this shape. Its tokens are the
// calldata's (zero bytes + 4 x nonzero bytes), at most 4 x 100 = 400 for
// transferWithMemo's 100 bytes (272 for transfer's 68), so the floor is at
// most 21,000 + 10 x 400 = 25,000, below the 21,000 + 13,000 = 34,000 that
// any intrinsic gas here starts at, and gas used is at least the intrinsic
// gas (which the front worker already took as the larger of the two).
//
// Budget: the serial kernel's target is 3 us/tx. Measured through xe_batch
// on a shared 5-vCPU Hand (EPYC 9554 VM, ~170 ns DRAM latency; direction
// only, scripts/engine/xe_kern.sh N=3, 1M transactions, 2 MiB pages, the
// ring full): 144-160 ns/tx at 20k accounts and 165-172 at 1M with 8-16
// records prefetched, 290 and 385 without; of that the record stream and
// loop ~55, fee ~21-25, transfer ~22-25, the expiring nonce ~90 (two random
// seen cells a transaction: the new hash's and the evicted one's). On XR
// records (256 B, lines 0-2 read, through u32 refs, results to cells),
// interleaved against the 128-byte record kernel on the same Hand (11
// rounds, pf 8, 2 MiB state pages, medians): 150 -> 169 ns/tx at 20k
// accounts, 166 -> 168 at 1M; xe_cg's trace 1,527 -> 1,600 instructions a
// transaction (parts=7 less parts=0 unchanged at 997).
// target 1,100 (1,005 measured: xe_cg's parts=7 less parts=0); the budget
// is the static bound rounded up, the largest over the builds that link it
// (9,308-9,312 in the node's xe builds, 6,230 in the kernel bench;
// 9,410 / 6,227 before xe_seen_kdel's cap of XE_SKD cells; at 49cb677b's
// compiler 9,425 / 6,543; 13,307 / 14,675 before 13034ada's codegen; every
// callee bounded, the largest the probes below): the straight-line
// transaction (~1,850, the bound before the seen probes' cap) plus two
// xe_seen_kfind and one xe_seen_kput at XE_SK cells each and one
// xe_seen_kdel at XE_SKD. A probe past them is xe_tx1's (off this budget).
// The insert usually skips xe_seen_kput's probe: the new hash's lookup
// already found the empty cell it goes to (xe_seen_near).
@refines(rx_ref_tx, rx_abs) @insns(9350) @halts("unreviewed") @span(m, XE_BYTES, r, XR_SZ, res, XE_RES, w, XE_WSB) @pre(wo <= XE_WSL_TX) fn xe_tx(m: u64, r: u64, res: u64, w: u64, wo: u64) -> u64 {
    let mi = m + XE_MISC;
    let parts = load64(mi + XM_PARTS);
    let a0 = load64(r + XR_IDX);
    let s = a0 & 4294967295;
    let t = a0 >> 32;
    let a1 = load64(r + XR_COLF);
    let tok = a1 & 65535;
    let ftk = (a1 >> 16) & 65535;
    let xf = a1 >> 32;
    let kind = (xf >> XR_K_SHIFT) & 15;
    if s >= XE_MAXA || t >= XE_MAXA || tok >= XE_NTOK || ftk >= XE_NTOK || (xf & XE_XF_MASK) != XE_XF_WANT || (kind != XR_K_TRANSFER && kind != XR_K_MEMO) || s == t || load64(r + XR_VA) != 0 {
        xe_slow(m, res, 1);         // xe_slow_rec says which
        return wo;
    }
    let amlo = load64(r + XR_AMT);
    let amhi = load64(r + XR_AMT + 8);
    let gl = load64(r + XR_GAS);
    let maxf = load64(r + XR_MAXFEE);
    let prio = load64(r + XR_PRIO);
    let vb = load64(r + XR_VB);
    let intr = load64(r + XR_LEN) >> 32;
    let now = load64(mi + XM_NOW);
    let bf = load64(mi + XM_BASEFEE);
    // ---- validity (hd_aa before the fee): nothing read from state
    if prio > maxf || maxf < bf {
        xe_none(m, res, XeStat.InvPrice);
        return wo;
    }
    // hd_aa's order: the block's and the fork's gas caps (handler.tl:2282,
    // 2286), then an expired valid_before (vb != 0, now >= vb: 2303), then
    // intrinsic gas (2525); vb == 0 only after the fee check (below).
    if gl > load64(mi + XM_GASLIM) || gl > XE_TXCAP {
        xe_none(m, res, XeStat.InvGas);
        return wo;
    }
    if vb != 0 && vb <= now {
        xe_none(m, res, XeStat.InvTime);
        return wo;
    }
    if gl < intr {
        xe_none(m, res, XeStat.InvGas);
        return wo;
    }
    let st = XeStat.Ok;
    // price = min(max fee, base fee + priority fee)
    let price = maxf;
    if bf <= maxf - prio {
        price = bf + prio;
    }
    let same = 0;
    if tok == ftk {
        same = 1;
    }
    let fl = m + XE_FLG;
    let ft = load8(fl + t);
    let fs = load8(fl + s);
    let cfg_t = load64(mi + XM_CFG + 8 * tok);
    let cfg_f = load64(mi + XM_CFG + 8 * ftk);
    // ---- fee: resolve and check (hd_ftf_resolve), read only
    let maxw = 0;
    let coll = 0;
    let pb = m + XE_COLB * ftk + 16 * s;     // balances[payer] in the fee token
    let pblo = load64(pb);
    let pbhi = load64(pb + 8);
    if (parts & XP_FEE) != 0 {
        maxw = xe_spend(gl, maxf);
        coll = xe_spend(gl, price);
        if maxw == XE_U64 || maxw == 0 || coll == 0 || (cfg_f & XC_FEE) == 0 || (fs & (XF_SLOW | XF_WIDE)) != 0 {
            xe_slow(m, res, 6);     // xe_slow_fee says which
            return wo;
        }
        if pbhi == 0 && pblo < maxw {
            xe_none(m, res, XeStat.InvFee);
            return wo;
        }
    }
    if vb == 0 {
        xe_none(m, res, XeStat.InvTime);
        return wo;
    }
    // ---- the expiring nonce (hd_ftn_mark), read only
    let h = r + XR_REPLAY;
    let ptr = load64(mi + XM_PTR);
    if ptr >= XE_RN {
        rt_fatal(92);                // the pointer is always below the ring's size
        return wo;
    }
    let ring = m + XE_RING + 32 * ptr;
    let oldc = 0;                    // the evicted hash's cell + 1 (> XE_SCAP: absent)
    let evict = 0;
    let hc = 0;                      // xe_seen_kfind's (or xe_seen_hint's) answer for the hash
    if (parts & XP_NONCE) != 0 {
        if vb <= now || vb - now > XE_WINDOW {
            st = XeStat.InvTime;
        } else {
            hc = xe_seen_kfind(m, h);
            if hc == XE_SRUN {
                hc = xe_seen_hint(m, XM_SHH);
                if hc > XE_SCAP {
                    return xe_seen_retry(m, wo);   // nothing written yet: xe_tx1 runs it again
                }
            }
            let hi = wsub(hc, 1);
            if hi < XE_SCAP {                // present (else absent: hc > XE_SCAP)
                if xe_seen_exp(m, hi) > now {
                    st = XeStat.InvReplay;
                }
            }
            if st == XeStat.Ok && xe_zero32(ring) == 0 {
                evict = 1;
                oldc = xe_seen_kfind(m, ring);
                if oldc == XE_SRUN {
                    oldc = xe_seen_hint(m, XM_SHR);
                    if oldc > XE_SCAP {
                        return xe_seen_retry(m, wo);
                    }
                }
                let oi = wsub(oldc, 1);
                if oi < XE_SCAP {                // present
                    if xe_seen_exp(m, oi) > now {
                        st = XeStat.InvRing;
                    }
                }
            }
        }
        if st != XeStat.Ok {
            xe_none(m, res, st);
            return wo;
        }
    }
    // ---- the call (hd_ftt_call), read only: the outcome, new balances, gas
    let fb = m + XE_COLB * tok + 16 * s;     // balances[from] in the token
    let tb = m + XE_COLB * tok + 16 * t;     // balances[to]
    // from's balance as the call reads it: after the fee's debit of coll
    // when the token is the fee token
    let flo = load64(fb);
    let fhi = load64(fb + 8);
    if same == 1 {
        flo = sbb(pblo, coll, 0);
        fhi = sbb(pbhi, 0, carry());
    }
    let nflo = 0;
    let nfhi = 0;
    let ntlo = 0;
    let nthi = 0;
    let callg = 0;
    // the call's input gas and its success logs: transfer's, or
    // transferWithMemo's (XR_K_MEMO)
    let cin = 90;
    let clog = 1756;
    if kind == XR_K_MEMO {
        cin = XE_MEMO_IN;
        clog = 1756 + XE_MEMO_LOG;
    }
    if (parts & XP_XFER) != 0 {
        if (cfg_t & XC_PLAIN) == 0 || ft != 0 || (fs & (XF_SLOW | XF_WIDE)) != 0 {
            xe_slow(m, res, 10);    // xe_slow_xfer says which
            return wo;
        }
        let slf = 2100;
        if same == 1 {
            slf = 100;
        }
        // input, account read, the three config slots, TLOAD, receive policy, balances[from]
        callg = cin + 2300 + xe_cfg_gas(same) + slf;
        nflo = sbb(flo, amlo, 0);
        nfhi = sbb(fhi, amhi, carry());
        if carry() != 0 {
            st = XeStat.Revert;          // InsufficientBalance: the call reverts here
        } else {
            let fz = 0;
            if (flo | fhi) == 0 {
                fz = 1;
            }
            let nfz = 0;
            if (nflo | nfhi) == 0 {
                nfz = 1;
            }
            let tlo = load64(tb);
            let thi = load64(tb + 8);
            ntlo = adc(tlo, amlo, 0);
            nthi = adc(thi, amhi, carry());
            let ovf = carry();
            let tz = 0;
            if (tlo | thi) == 0 {
                tz = 1;
            }
            let ntz = 0;
            if (ntlo | nthi) == 0 {
                ntz = 1;
            }
            if fz != nfz || tz != ntz || ovf != 0 {
                // a TIP-1060 credit, or Panic(0x11) past 2^128
                let sc = 18;
                if tz != ntz {
                    sc = 17;
                }
                if fz != nfz {
                    sc = 16;
                }
                xe_slow(m, res, sc);
                return wo;
            }
            let unch = 0;
            if (amlo | amhi) == 0 {
                unch = 1;
            }
            // balances[from]: dirty when the fee debited it (orig != cur)
            let ocf = 1 - same;
            callg = callg + xe_sst_gas(unch, ocf) + 2100 + xe_sst_gas(unch, 1) + clog;
        }
    }
    // gas: intrinsic + the call, no refund on these paths (no floor: above)
    if gl - intr < callg + XE_MARGIN {
        xe_slow(m, res, 19);               // could run out of gas: the generic path meters it
        return wo;
    }
    let used = intr + callg;
    // ---- fee settlement (hd_ftf_pre then hd_ftf_post), net: the payer
    // pays actual = ceil(used * price / 1e12) <= coll; the fee manager's
    // balance and collected_fees[coinbase][fee token] gain it
    let actual = 0;
    let fm = load64(mi + XM_FM);
    if fm >= XE_MAXA {
        rt_fatal(93);
        return wo;
    }
    let fmb = m + XE_COLB * ftk + 16 * fm;
    let cl = mi + XM_COLL + 16 * ftk;
    let fmlo = 0;
    let fmhi = 0;
    let cllo = 0;
    let clhi = 0;
    if (parts & XP_FEE) != 0 {
        actual = xe_spend(used, price);
        if actual > coll {
            rt_fatal(94);            // used <= gas limit and price <= max fee
            return wo;
        }
        fmlo = adc(load64(fmb), actual, 0);
        fmhi = adc(load64(fmb + 8), 0, carry());
        let o1 = carry();
        cllo = adc(load64(cl), actual, 0);
        clhi = adc(load64(cl + 8), 0, carry());
        if o1 != 0 || carry() != 0 {
            xe_slow(m, res, 20);
            return wo;
        }
    }
    // ---- writes: nothing above wrote
    if (parts & XP_NONCE) != 0 {
        let dr = 0;                  // xe_seen_kdel's state: 0 done (or no eviction)
        let ne = w + wo;
        store64(ne, XwKind.Nonce | (evict << 8) | (ptr << 32));
        store64(ne + 8, vb);
        store64(ne + 16, 0);
        store64(ne + 24, 0);
        store64(ne + 32, load64(h));
        store64(ne + 40, load64(h + 8));
        store64(ne + 48, load64(h + 16));
        store64(ne + 56, load64(h + 24));
        wo = wo + 64;
        if evict == 1 {
            store64(ne + 64, load64(ring));
            store64(ne + 72, load64(ring + 8));
            store64(ne + 80, load64(ring + 16));
            store64(ne + 88, load64(ring + 24));
            wo = wo + 32;
            let oi = wsub(oldc, 1);
            if oi < XE_SCAP {
                dr = xe_seen_kdel(m, oi);
            }
        }
        store64(ring, load64(h));
        store64(ring + 8, load64(h + 8));
        store64(ring + 16, load64(h + 16));
        store64(ring + 24, load64(h + 24));
        // the insert, unless the shift stopped mid-run; what the capped
        // probes left, xe_tx1 finishes before anything probes again
        if dr != 0 {
            xe_seen_defer(m, dr, ptr, vb);
        } else if hc > XE_SCAP && xe_seen_near((hc - 1) & XE_SMASK, oldc) == 1 {
            // xe_seen_kput's insert, at the cell the lookup found empty
            store64(m + XE_SEEN + 8 * ((hc - 1) & XE_SMASK), (load64(h) & 18446744073705357312) | (ptr + 1));
            store64(m + XE_EXP + 8 * ptr, vb);
        } else if xe_seen_kput(m, h, ptr, vb) != 0 {
            xe_seen_defer(m, 0, ptr, vb);
        }
        let np = ptr + 1;
        if np >= XE_RN {
            np = 0;
        }
        store64(mi + XM_PTR, np);
    }
    let plo = pblo;
    let phi = pbhi;
    if (parts & XP_FEE) != 0 {
        plo = sbb(pblo, actual, 0);
        phi = sbb(pbhi, 0, carry());
        store64(fmb, fmlo);
        store64(fmb + 8, fmhi);
        store64(cl, cllo);
        store64(cl + 8, clhi);
    }
    let pw = 0;
    if (parts & XP_FEE) != 0 {
        pw = 1;
    }
    if st == XeStat.Ok && (parts & XP_XFER) != 0 {
        if same == 1 {
            // the payer's final balance: less the fee and the amount
            plo = sbb(plo, amlo, 0);
            phi = sbb(phi, amhi, carry());
            pw = 1;
        } else {
            store64(fb, nflo);
            store64(fb + 8, nfhi);
            xe_ws_bal(w, wo, tok, s, nflo, nfhi);
            wo = wo + 32;
        }
        store64(tb, ntlo);
        store64(tb + 8, nthi);
        xe_ws_bal(w, wo, tok, t, ntlo, nthi);
        wo = wo + 32;
    }
    if pw == 1 {
        store64(pb, plo);
        store64(pb + 8, phi);
        xe_ws_bal(w, wo, ftk, s, plo, phi);
        wo = wo + 32;
    }
    if used > XE_TXCAP {
        rt_fatal(97);                // used <= gas limit <= XE_TXCAP
        return wo;
    }
    xe_count(m, st);
    @ignore("writes the result record; its return only echoes st") xe_out(res, st, used);
    return wo;
}

// One transaction: xe_tx, then whatever its capped seen probes left
// (XM_SPEND, the hot probes' comment): a lookup that read XE_SK cells
// (XE_SP_RETRY: nothing was written; run it again with both hashes' exact
// cells), or a shift or insert past XE_SK cells (XE_SP_DEFER: finish the
// shift, then insert). Callers run transactions through this (or, as
// xe_batch, check XM_SPEND after xe_tx the same way), never through xe_tx
// alone: until it is done the seen table may be mid-shift.
// Budget: the static bound rounded up, the largest over the builds that
// link it (9,339-9,343 in the node's xe builds, 6,257 in the kernel
// bench; 9,444 / 6,558 at aca1aa76's compiler): xe_tx and the XM_SPEND
// check, xe_seen_fix an @event (its uncapped probes are not budgeted).
@insns(9380) @total @span(m, XE_BYTES, r, XR_SZ, res, XE_RES, w, XE_WSB) @pre(wo <= XE_WSL_TX) fn xe_tx1(m: u64, r: u64, res: u64, w: u64, wo: u64) -> u64 {
    let o = xe_tx(m, r, res, w, wo);
    if load64(m + XE_MISC + XM_SPEND) != 0 {
        return xe_seen_fix(m, r, res, w, wo, o);
    }
    return o;
}

// xe_tx1's off path (o: xe_tx's return), counted in XM_SRUN. An @event:
// it follows runs to their end (xe_seen_find, xe_seen_put, xe_seen_drun),
// which nothing caps (hashes ground to one home build them; the hot
// probes' comment puts a probe past XE_SK cells at about one transaction
// in 3.6 million), so xe_tx1's and xe_batch's budgets count it 0.
@event("probe overflow: counted, not budgeted") @halts("unreviewed") @span(m, XE_BYTES, r, XR_SZ, res, XE_RES, w, XE_WSB) @pre(wo <= XE_WSL_TX) fn xe_seen_fix(m: u64, r: u64, res: u64, w: u64, wo: u64, o: u64) -> u64 {
    let mi = m + XE_MISC;
    store64(mi + XM_SRUN, wadd(load64(mi + XM_SRUN), 1));
    let wn = o;
    if load64(mi + XM_SPEND) == XE_SP_RETRY {
        store64(mi + XM_SPEND, 0);
        let ptr = load64(mi + XM_PTR);
        if ptr >= XE_RN {
            rt_fatal(92);
            return o;
        }
        let ring = m + XE_RING + 32 * ptr;
        let hr = 0;
        if xe_zero32(ring) == 0 {
            hr = xe_seen_find(m, ring);
        }
        store64(mi + XM_SHH, xe_seen_find(m, r + XR_REPLAY));
        store64(mi + XM_SHR, hr);
        store64(mi + XM_SHINT, 1);
        wn = xe_tx(m, r, res, w, wo);
        store64(mi + XM_SHINT, 0);
    }
    let pend = load64(mi + XM_SPEND);
    if pend == XE_SP_DEFER {
        let d = load64(mi + XM_SDEL);
        if d != 0 {
            let ho = wsub(d & 4294967295, 1);
            let j = d >> 32;
            if ho >= XE_SCAP || j >= XE_SCAP {
                rt_fatal(89);
                return wn;
            }
            xe_seen_drun(m, ho, j);
        }
        let p = load64(mi + XM_SPUTP);
        if p >= XE_RN {
            rt_fatal(89);
            return wn;
        }
        xe_seen_put(m, m + XE_RING + 32 * p, p, load64(mi + XM_SPUTX));
    } else if pend != 0 {
        rt_fatal(89);                // the run again with the exact cells answers every lookup
        return wn;
    }
    store64(mi + XM_SPEND, 0);
    return wn;
}

// Prefetch the three lines of the record at r xe_tx reads (lines 0-2).
@insns(20) @total @span(r, XR_SZ) fn xe_pf_rec(r: u64) -> u64 {
    prefetch(r);
    prefetch(r + 64);
    prefetch(r + 128);
    return 0;
}

// Prefetch what xe_tx will read for the record at r (XR): the three
// balance cells, both accounts' flags and the seen cell of its hash. An
// index past the kernel's (XeStat.Slow: xe_tx reads none of these)
// prefetches the cell it masks to, harmlessly.
@insns(90) @total @span(m, XE_BYTES, r, XR_SZ) fn xe_pf_tx(m: u64, r: u64) -> u64 {
    let a0 = load64(r + XR_IDX);
    let s = a0 & (XE_MAXA - 1);
    let t = (a0 >> 32) & (XE_MAXA - 1);
    let a1 = load64(r + XR_COLF);
    let tok = a1 & 3;
    let ftk = (a1 >> 16) & 3;
    prefetch(m + XE_COLB * ftk + 16 * s);
    prefetch(m + XE_COLB * tok + 16 * s);
    prefetch(m + XE_COLB * tok + 16 * t);
    prefetch(m + XE_FLG + t);
    prefetch(m + XE_FLG + s);
    // the probe may run into the next line (a home in a line's last cells)
    let c = m + XE_SEEN + 8 * ((load64(r + XR_REPLAY) >> 22) & XE_SMASK);
    prefetch(c);
    prefetch(c + 24);
    return 0;
}

const XE_PF_RING = 64;
const XE_PFR_K = 1;

// Prefetch the seen cell of the hash in ring slot p (the one evicted when
// the pointer reaches it).
@insns(55) @total @span(m, XE_BYTES) @pre(p < XE_RN) fn xe_pf_ring(m: u64, p: u64) -> u64 {
    let h0 = load64(m + XE_RING + 32 * p);
    let c = m + XE_SEEN + 8 * ((h0 >> 22) & XE_SMASK);
    prefetch(c);
    prefetch(c + 24);
    // the ring slot read here XE_PF_RING transactions from now (a demand
    // load: the stream prefetcher may not run that far ahead of a strided
    // read among random ones)
    let q = p + XE_PF_RING;
    if q >= XE_RN {
        q = q - XE_RN;
    }
    if q < XE_RN {
        prefetch(m + XE_RING + 32 * q);
    }
    return 0;
}

// Run positions i0 to i0 + n - 1 (n <= XE_BATCH) of a block of nr
// transactions, given as nr u32 refs at refs into the slab of ns records
// (XR; admission's pool slab: position i's record is at slab + XR_SZ *
// ref i, and a ref at or past ns halts), position i's result to cell i of
// the nr at res; prefetching pf positions ahead (0: none) within the
// block, so the next batch starts prefetched: their state cells pf ahead,
// their record's three lines 3 * pf ahead (the state prefetch reads lines
// 0 and 2; 3 * pf measured ahead of 2 * pf on the Hand, interleaved runs).
// The write set goes to w (XE_WSB bytes). Returns its length.
// Budget: linear in n, the static bound rounded up (41 + 9,623 * n in the
// node's xe builds, 41 + 6,488 * n in the kernel bench; 41 + 9,733 * n /
// 41 + 6,825 * n at aca1aa76's compiler; xe_seen_fix an @event, as in
// xe_tx1).
@insns(50 + 9650 * n) @refines(rx_ref_tx, rx_abs) @halts("unreviewed") @span(m, XE_BYTES, slab, ns * XR_SZ, refs, nr * 4, res, nr * XE_RES, w, XE_WSB) @pre(n <= XE_BATCH && pf <= 64) fn xe_batch(m: u64, slab: u64, ns: u64, refs: u64, nr: u64, i0: u64, n: u64, res: u64, w: u64, pf: u64) -> u64 {
    let wo = 0;
    if i0 >= nr || n > nr - i0 {
        rt_fatal(98);                    // positions outside the block
        return wo;
    }
    let k = 0;
    while k < n fuel XE_BATCH {
        let i = wadd(i0, k);
        if i >= nr {
            rt_fatal(98);
            return wo;
        }
        if pf != 0 {
            let j2 = i + 3 * pf;
            if j2 < nr {
                let q2 = xe_ref(refs, nr, j2);
                if q2 < ns {
                    xe_pf_rec(slab + XR_SZ * q2);
                }
            }
            let j = i + pf;
            if j < nr {
                let q1 = xe_ref(refs, nr, j);
                if q1 < ns {
                    xe_pf_tx(m, slab + XR_SZ * q1);
                }
            }
            let p = load64(m + XE_MISC + XM_PTR);
            if p < XE_RN {
                p = p + XE_PFR_K * pf;
                if p >= XE_RN {
                    p = p - XE_RN;
                }
                if p < XE_RN {
                    xe_pf_ring(m, p);
                }
            }
        }
        if wo > XE_WSL_TX {
            rt_fatal(95);
            return wo;
        }
        let q = xe_ref(refs, nr, i);
        if q >= ns {
            rt_fatal(98);                // a ref outside the slab
            return wo;
        }
        let w0 = wo;
        wo = xe_tx(m, slab + XR_SZ * q, res + XE_RES * i, w, w0);
        if load64(m + XE_MISC + XM_SPEND) != 0 {
            wo = xe_seen_fix(m, slab + XR_SZ * q, res + XE_RES * i, w, w0, wo);
        }
        k = k + 1;
    }
    return wo;
}

// Close the block: the fee manager's balance and collected fees in every
// fee token, and the ring pointer, into the write set at w + wo (at most
// 2 * XE_NTOK + 1 entries); returns the new offset.
// measured ~200 (static bound 369 in the node's build at 49cb677b, 321 in
// the kernel bench; 532 before 13034ada)
@refines(rx_ref_close, rx_abs) @insns(375) @halts("unreviewed") @span(m, XE_BYTES, w, XE_WSB) @pre(wo <= XE_WSL_CL) fn xe_close(m: u64, w: u64, wo: u64) -> u64 {
    let mi = m + XE_MISC;
    let fm = load64(mi + XM_FM);
    let o = wo;
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        if (load64(mi + XM_CFG + 8 * t) & XC_FEE) != 0 && fm < XE_MAXA && o <= XE_WSL_E - 32 {
            let b = m + XE_COLB * t + 16 * fm;
            xe_ws_bal(w, o, t, fm, load64(b), load64(b + 8));
            xe_ws4(w, o + 32, XwKind.Coll | (t << 8), load64(mi + XM_COLL + 16 * t), load64(mi + XM_COLL + 16 * t + 8), 0);
            o = o + 64;
        }
        t = t + 1;
    }
    if o > XE_WSL_E {
        rt_fatal(96);
        return o;
    }
    xe_ws4(w, o, XwKind.Ptr, load64(mi + XM_PTR), 0, 0);
    return o + 32;
}
unitless xe_out.gas "the gas used, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
