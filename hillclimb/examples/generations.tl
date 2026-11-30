// Proposed syntax (does not compile): docs/HILLCLIMB.md sections 3.4, 3.5.
// tl0. Today src-tl/node/handler_ft.tl keeps state.tl entry indexes across
// transactions and proves it safe in comments. With a generation and
// binding times, the compiler memoises and the comment becomes a check.

// A generation: Entry@Sx is valid until sx_reset, the only function that
// ends it. tl0c checks that nothing else removes or moves entries (the
// tables are priv to state.tl) and that sx_reset bumps the generation.
gen Sx ends by sx_reset;

// Pure within the generation: same arguments, same entry, until sx_reset.
// Effects that break it (a soft-load retry, px_touch's marks) are what
// the check rejects; today the comment lists them as exceptions by hand.
@pure_in(Sx) fn hd_ent(a20: Addr, k32: Key) -> Entry@Sx;

// Binding times: fork <= chain <= block <= tx <= dynamic.
@stage(chain) const NONCE_MANAGER: Addr;
@stage(block) var coinbase: Addr;

fn hd_ft_fee(tok: Addr @stage(tx), payer: Addr @stage(tx)) -> u64 {
    // fork-stage key: computed once per fork, folded into the lane
    let ring = hd_ent(NONCE_MANAGER, slot_key(3));
    // block-stage arguments: memoised per block and generation automatically
    let vt = hd_ent(FEE_MANAGER, map_key(coinbase, 0));
    // tx-stage: looked up per transaction, as today
    let bal = hd_ent(tok, map_key(payer, 9));
    // ...
}

// An Entry@Sx kept past a possible sx_reset:
//
//   error[gen]: hd_ft_fee: ring is Entry@Sx, used after a call that may
//   reach sx_reset (blk_end, line N): the generation may have ended
//
// is bugrev/stale_read_677's class, rejected by the same rule.
