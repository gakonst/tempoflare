// TIP-20 factory, node-bound (gen0): the selectors of Tempo's TIP20Factory
// (crates/precompiles/src/tip20_factory/{mod,dispatch}.rs) that the node
// runs from this program; node/pc_sys.tl keeps createToken (node abi_group
// PA_FACTORY else np_factory_rest). examples/precompiles/tip20_factory.tl
// is the model the oracle checks; the factory keeps no storage these
// selectors read.
// Slice 1: isTIP20(token) (is_tip20: the TIP-20 prefix, then the account's
// code, a metered account read: np_403_migration_tip20) and
// getTokenAddress(sender, salt) (compute_tip20_address: 0x20c0, ten zero
// bytes, then the first 8 bytes of keccak256(sender || salt) as the id,
// which tf_addr_host computes; an id below 1024 is AddressReserved).
ledger tip20_factory_node;

// 0x20c0000000000000000000000000000000000000: a TIP-20 address less its id
const TIP20_BASE: u256 = 186969447744480744418635461997883862866139807744;
const RESERVED_IDS: u256 = 1024;

extern is_tip20: map[address] bool;
// the id of compute_tip20_address(sender, salt), set by the abi's host
extern token_id: u64;
// the call's return words (ghosts, not storage)
state out: u256;
state out_bool: bool;

// Ledger properties (docs/PROPERTIES.md): the factory keeps no storage
// these selectors read or write (createToken, the op that registers a
// token, is the node's np_factory_rest), so each op's frame is its return
// ghost.

op is_tip20_token(token: address)
    modifies out_bool
{
    if is_tip20[token] {
        out_bool = true;
    } else {
        out_bool = false;
    }
}

op get_token_address(sender: address, salt: bytes32)
    modifies out
    ensures out == TIP20_BASE + token_id
{
    require token_id >= RESERVED_IDS else AddressReserved;
    out = TIP20_BASE + token_id;
}

node checked;
node account tf_a;
node ghost out;
node ghost out_bool;
node input is_tip20 host np_403_migration_tip20 metered;
node input token_id;
node revert AddressReserved = 0x98387502;
node abi_group PA_FACTORY else np_factory_rest;
node abi is_tip20_token = 0x35ec42c9 returns out_bool;
node abi get_token_address = 0x9ed7cd64 host tf_addr_host returns out word;
