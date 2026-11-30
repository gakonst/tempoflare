// The node/iface.tl state calls where nothing traces them: each forwards to
// the linked state backend's bk_state_* (node/state_store.tl over
// node/witness.tl, node/state_full.tl over store/state.tl's table, or
// node/state_disk3.tl). Every backend defines the bk_state_* names and
// none defines state_*: a build links exactly one front, this file or
// node/rpc_trace_state.tl (the follower's tracing overlay,
// scripts/node-follow/build.sh). node/sources.sh links it ahead of the
// precompiles and exec so each call inlines (tl0c inlines a small body
// compiled before its caller): the hot path pays no extra call. Checked:
// each forwarder declares the spans its backends' bk_state_* declare
// (state_begin_block's parent root is 0 or 32 bytes, which a span cannot
// state: none). The readers of an account or slot first put the committed
// head back when it is only lazily there (bk_home_due, which every backend
// declares and only node/state_full.tl's ovl_home_lazy sets): one load and
// a branch not taken inside a block. A code is read by its hash, the same
// at every position; a block's begin and the roots settle in the backend.

@deterministic;
fn state_begin_block(number: BlockNum, parent_root32: u64) -> u64 { return bk_state_begin_block(number, parent_root32); }
fn state_commit() -> u64 { return bk_state_commit(); }
fn state_abort() -> u64 { return bk_state_abort(); }
@span(addr20, 20, bal32, 32, codehash32, 32) fn state_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 { if bk_home_due != 0 { bk_state_home_a(addr20, 0); } return bk_state_account(addr20, bal32, codehash32); }
@span(addr20, 20, bal32, 32, codehash32, 32) fn state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 { return bk_state_set_account(addr20, nonce, bal32, codehash32); }
@span(addr20, 20, slot32, 32, out32, 32) fn state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 { if bk_home_due != 0 { bk_state_home_s(addr20, slot32); } return bk_state_sload(addr20, slot32, out32); }
@span(addr20, 20, slot32, 32, val32, 32) fn state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 { return bk_state_sstore(addr20, slot32, val32); }

// The write-back's trie-key offer (exec/tempo.tl tp_hk), to the backend.
@total @span(k32, 32, h32, 32) fn state_hslot_offer(k32: u64, h32: u64) -> u64 { return bk_state_hslot_offer(k32, h32); }
@span(codehash32, 32) fn state_code(codehash32: CodeHash) -> u64 { return bk_state_code(codehash32); }
@span(addr20, 20, code, code_len) fn state_set_code(addr20: u64, code: u64, code_len: u64) -> u64 { return bk_state_set_code(addr20, code, code_len); }
@span(addr20, 20, out32, 32) fn state_config_commitment(addr20: u64, out32: u64) -> u64 { if bk_home_due != 0 { bk_state_home_a(addr20, 0); } return bk_state_config_commitment(addr20, out32); }
@span(addr20, 20, h32, 32) fn state_set_config_commitment(addr20: u64, h32: u64) -> u64 { return bk_state_set_config_commitment(addr20, h32); }
@span(addr20, 20) fn state_exists(addr20: u64) -> u64 { if bk_home_due != 0 { bk_state_home_a(addr20, 0); } return bk_state_exists(addr20); }
@span(addr20, 20) fn state_has_storage(addr20: u64) -> u64 { if bk_home_due != 0 { bk_state_home_a(addr20, 1); } return bk_state_has_storage(addr20); }
@span(addr20, 20) fn state_destroy(addr20: u64) -> u64 { return bk_state_destroy(addr20); }

unitless state_begin_block.parent_root32 "the address of the parent's 32-byte state root, or 0; kept u64: this one-line forwarder is inlined where callers pass the literal 0, and tl0c binds a literal or lone-local argument only to a parameter spelled u64 (a unit here changes the ELF)";
unitless state_set_code.code_len "the code's byte length; kept u64: this one-line forwarder is inlined, and tl0c binds a literal or lone-local argument only to a parameter spelled u64 (a unit here changes the ELF)";
