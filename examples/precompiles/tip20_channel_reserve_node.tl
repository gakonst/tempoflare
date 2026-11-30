// TIP-20 channel reserve, node-bound (gen0): the selectors of Tempo's
// TIP20ChannelReserve (crates/precompiles/src/tip20_channel_reserve/
// {mod,dispatch}.rs) that the node runs from this program, over the
// reference's storage layout; node/pc_chan.tl keeps the rest (node
// abi_group PA_CHAN else np_chan_rest). examples/precompiles/
// tip20_channel_reserve.tl is the model of the state-changing surface the
// oracle checks; this program binds storage, so its cells are the
// reference's fields:
//   slot 0 channel_states: Mapping<B256, PackedChannelState> (settled u96
//          at bytes 20..31, deposit u96 at 8..19, close_requested_at u32 at
//          4..7, the rest flags no view returns)
//   slot 1 channel_storage_credits: Mapping<Address, u64>
// Slice 1: the constants CLOSE_GRACE_PERIOD and VOUCHER_TYPEHASH,
// getChannelState(channelId) (one metered SLOAD of the packed word, its
// three fields as words) and storageCredits(user) (T7+, a u64 read with
// from_word: Panic(0x11) above it).
ledger tip20_channel_reserve_node;

const CLOSE_GRACE_PERIOD: u256 = 900;
// keccak256("Voucher(bytes32 channelId,uint96 cumulativeAmount)")
const VOUCHER_TYPEHASH: u256 = 32200268048541899400064294170182850108818210129594934677242771890560492092392;

state ch_settled: map[bytes32] u256;
state ch_deposit: map[bytes32] u256;
state ch_close_at: map[bytes32] u256;
state channel_storage_credits: map[address] u256;
// the call's return words (ghosts, not storage)
state out: u256;
state out_b: u256;
state out_c: u256;

// Ledger properties (docs/PROPERTIES.md), proven by tlc check on this
// program, the one the node's module is generated from.
// tip20_channel_reserve.tl's conservation (holders: sum(balance) == held;
// reserved: sum(escrow) == reserve_balance) has no counterpart here: the
// generated selectors are views, and open, settle, top_up, close and
// withdraw (every op that moves a deposit) stay the node's hand-written
// np_chan_rest. What holds of the generated module is that it writes no
// channel or credit cell at all.
invariant settled_kept[c: bytes32]: ch_settled[c] == old(ch_settled[c]);
invariant deposit_kept[c: bytes32]: ch_deposit[c] == old(ch_deposit[c]);
invariant close_at_kept[c: bytes32]: ch_close_at[c] == old(ch_close_at[c]);
invariant credits_kept[a: address]: channel_storage_credits[a] == old(channel_storage_credits[a]);

op close_grace_period() {
    out = CLOSE_GRACE_PERIOD;
}

op voucher_typehash() {
    out = VOUCHER_TYPEHASH;
}

op get_channel_state(channel_id: bytes32) {
    out = ch_settled[channel_id];
    out_b = ch_deposit[channel_id];
    out_c = ch_close_at[channel_id];
}

op storage_credits_of(user: address) {
    out = channel_storage_credits[user];
}

node account ch_a;
node slot ch_settled = 0 field 20 12;
node slot ch_deposit = 0 field 8 12;
node slot ch_close_at = 0 field 4 4;
node pad 0 field 0 4 kept;
node slot channel_storage_credits = 1 checked 8;
node ghost out;
node ghost out_b;
node ghost out_c;
node abi_group PA_CHAN else np_chan_rest;
node abi close_grace_period = 0x956c8327 returns out word;
node abi voucher_typehash = 0x94739e87 returns out word;
node abi get_channel_state = 0xd18da8b1 returns out out_b out_c;
node abi storage_credits_of = 0x4d65338b since T7 returns out word;
node checked;
