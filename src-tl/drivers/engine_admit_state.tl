// The node/iface.tl state calls with a count of each read and write, for
// the admission microbenchmark's count build (scripts/engine/admit_bench.sh
// links it as STATE_API in place of node/state_api.tl): each forwards to
// the linked backend's bk_state_* as node/state_api.tl does, after
// drivers/engine_admit.tl's ea_note (kind 1 account, 2 slot, 3 exists,
// 4 has_storage, 5 code, 6 account write, 7 slot write, 8 begin_block,
// 9 abort), which counts it per admission stage and logs tx 0's. The timing
// build links node/state_api.tl itself, so its numbers carry no counting.
// Checked: each is a one-line @trusted forwarder (the backends' bk_state_*
// are @legacy), with its row in docs/ARCHITECTURE.md's trusted table, but
// state_hslot_offer, whose backends are @total.

fn state_begin_block(number: u64, parent_root32: u64) -> u64 { ea_note(8, 0, 0); return bk_state_begin_block(number, parent_root32); }
fn state_commit() -> u64 { return bk_state_commit(); }
fn state_abort() -> u64 { ea_note(9, 0, 0); return bk_state_abort(); }
@trusted("the count build's state front: ea_note, then node/state_full.tl's bk_state_account (@legacy, not checked yet)") fn state_account(addr20: u64, bal32: u64, codehash32: u64) -> u64 { ea_note(1, addr20, 0); return bk_state_account(addr20, bal32, codehash32); }
@trusted("the count build's state front: ea_note, then node/state_full.tl's bk_state_set_account (@legacy, not checked yet)") fn state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: u64) -> u64 { ea_note(6, addr20, 0); return bk_state_set_account(addr20, nonce, bal32, codehash32); }
fn state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 { ea_note(2, addr20, slot32); return bk_state_sload(addr20, slot32, out32); }
@trusted("the count build's state front: ea_note, then node/state_full.tl's bk_state_sstore (@legacy, not checked yet)") fn state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 { ea_note(7, addr20, slot32); return bk_state_sstore(addr20, slot32, val32); }
// The write-back's trie-key offer (exec/tempo.tl tp_hk), to the backend; not counted.
@total @span(k32, 32, h32, 32) fn state_hslot_offer(k32: u64, h32: u64) -> u64 { return bk_state_hslot_offer(k32, h32); }
fn state_code(codehash32: u64) -> u64 { ea_note(5, 0, 0); return bk_state_code(codehash32); }
@trusted("the count build's state front: node/state_full.tl's bk_state_set_code (@legacy, not checked yet)") fn state_set_code(addr20: u64, code: u64, code_len: u64) -> u64 { return bk_state_set_code(addr20, code, code_len); }
fn state_config_commitment(addr20: u64, out32: u64) -> u64 { return bk_state_config_commitment(addr20, out32); }
fn state_set_config_commitment(addr20: u64, h32: u64) -> u64 { return bk_state_set_config_commitment(addr20, h32); }
fn state_exists(addr20: u64) -> u64 { ea_note(3, addr20, 0); return bk_state_exists(addr20); }
fn state_has_storage(addr20: u64) -> u64 { ea_note(4, addr20, 0); return bk_state_has_storage(addr20); }
fn state_destroy(addr20: u64) -> u64 { return bk_state_destroy(addr20); }
