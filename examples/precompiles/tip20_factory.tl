// TIP-20 factory as a tl-ledger program: the state-changing surface of
// crates/precompiles/src/tip20_factory/{mod,dispatch}.rs in tempoxyz/tempo at
// 18679029 (latest fork: T12+, so createToken with a logo (T5+) is in).
//
// Ops -> reference (mod.rs):
//   create_token                    TIP20Factory::create_token (createToken_0)
//   create_token_with_logo          create_token_with_logo (createToken_1, T5+)
//   create_token_reserved_address   create_token_reserved_address (genesis and
//                                   hardfork bootstrap of protocol tokens, no ABI)
//
// The factory has no storage of its own: its state is which TIP-20 addresses
// carry code. is_tip20(a) is "a has the TIP-20 prefix and code"; a TIP-20
// address is TIP20_PREFIX || id with a u64 id, so the set is is_tip20[id].
// There is no token counter: ids come from keccak256(abi.encode(sender, salt)),
// ids below RESERVED_SIZE (1024) are the protocol's.
//
// Conventions (as tip20.tl): sender is msg.sender; checks in the reference's
// order; events are not state; strings are their keccak256 (bytes32), so
// currency == "USD" is a comparison with USD_CURRENCY; extern state is
// read-only input, as it stands when the op runs.
//
// WITNESS: the derived id is a hash the ledger cannot compute and tl cannot
// key a map by an extern's value, so create ops take it as token_id and check
// it against the extern derived_id with WitnessMismatch, a variant the
// reference never returns.
//
// Left out: the new token's initial state (name, symbol, currency, quote
// tokens, supply cap, roles, logo URI: TIP20Token::initialize and
// write_logo_uri, tip20.tl's state) and initialize's T9+ call to the TIP-403
// registry's set_token_transfer_policy (tip403_registry.tl's op).

ledger tip20_factory;

const RESERVED_SIZE: u256 = 1024;
// PATH_USD_ADDRESS is TIP20_PREFIX || 0.
const PATH_USD_ID: u64 = 0;
// keccak256("USD") and keccak256("").
const USD_CURRENCY: bytes32 = 0xc4ae21aac0c6549d71dd96035b7e0bdb6c79ebdba8891b666115bc976d16a29e;
const EMPTY_STRING: bytes32 = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;

state is_tip20: map[u64] bool;

// compute_tip20_address: the first 8 bytes of keccak256(abi.encode(sender, salt)).
extern derived_id: map[address][bytes32] u256;
// The quoteToken argument carries the TIP-20 prefix (quote_id is its low 8 bytes).
extern quote_has_prefix: bool;
// create_token_reserved_address: quote_token is address(0); address has the prefix.
extern quote_is_zero: bool;
extern target_has_prefix: bool;
// TIP20Token(quote).currency() == "USD" (the quote token's own storage).
extern usd_token: map[u64] bool;
// TIP20Token::validate_logo_uri, by the URI's hash (as tip20.tl).
extern logo_uri_too_long: map[bytes32] bool;
extern logo_uri_invalid: map[bytes32] bool;
// Step invariants (docs/PROPERTIES.md): hold across every op.
invariant tip20_once[id: u64]: is_tip20[id] when old(is_tip20[id]);

// No deployment lands on an address that already carries a TIP-20.
guard fresh: !is_tip20[token_id] before is_tip20;

// Properties (docs/PROPERTIES.md), from TIP20Factory::create_token: the op
// deploys exactly the derived, unreserved, not yet deployed id, over a
// deployed TIP-20 quote (a USD one for a USD token), and charges the two
// is_tip20 reads (the new address, then the quote).
op create_token(sender: address, salt: bytes32, token_id: u64, quote_id: u64, currency: bytes32)
    modifies is_tip20[token_id]
    ensures is_tip20[token_id] && is_tip20[quote_id]
    ensures !old(is_tip20[token_id]) && old(is_tip20[quote_id])
    ensures token_id >= RESERVED_SIZE && token_id == derived_id[sender][salt]
    ensures quote_has_prefix
    ensures usd_token[quote_id] when currency == USD_CURRENCY
    ensures read(is_tip20[token_id]) && read(is_tip20[quote_id])
{
    require token_id == derived_id[sender][salt] else WitnessMismatch; // WITNESS
    require !is_tip20[token_id] else TokenAlreadyExists;
    require quote_has_prefix && is_tip20[quote_id] else InvalidQuoteToken;
    if currency == USD_CURRENCY {
        require usd_token[quote_id] else InvalidQuoteToken;
    }
    require token_id >= RESERVED_SIZE else AddressReserved;
    is_tip20[token_id] = true;
}

// A non-empty logo URI is validated before create_token's checks.
// create_token's properties, and a non-empty URI passed validate_logo_uri.
op create_token_with_logo(sender: address, salt: bytes32, token_id: u64, quote_id: u64, currency: bytes32, logo_uri: bytes32)
    modifies is_tip20[token_id]
    ensures is_tip20[token_id] && is_tip20[quote_id]
    ensures !old(is_tip20[token_id]) && old(is_tip20[quote_id])
    ensures token_id >= RESERVED_SIZE && token_id == derived_id[sender][salt]
    ensures quote_has_prefix
    ensures usd_token[quote_id] when currency == USD_CURRENCY
    ensures !logo_uri_too_long[logo_uri] && !logo_uri_invalid[logo_uri] when logo_uri != EMPTY_STRING
    ensures read(is_tip20[token_id]) && read(is_tip20[quote_id])
{
    if logo_uri != EMPTY_STRING {
        require !logo_uri_too_long[logo_uri] else LogoURITooLong;
        require !logo_uri_invalid[logo_uri] else InvalidLogoURI;
    }
    require token_id == derived_id[sender][salt] else WitnessMismatch; // WITNESS
    require !is_tip20[token_id] else TokenAlreadyExists;
    require quote_has_prefix && is_tip20[quote_id] else InvalidQuoteToken;
    if currency == USD_CURRENCY {
        require usd_token[quote_id] else InvalidQuoteToken;
    }
    require token_id >= RESERVED_SIZE else AddressReserved;
    is_tip20[token_id] = true;
}

// pathUSD alone takes quote token address(0); every other quote must be a
// deployed TIP-20, USD for a USD token.
// Properties, from create_token_reserved_address: a prefixed reserved id,
// deployed once; with a nonzero quote it is not pathUSD and the quote is a
// deployed TIP-20 (USD for a USD token), read after the target.
op create_token_reserved_address(token_id: u64, quote_id: u64, currency: bytes32)
    modifies is_tip20[token_id]
    ensures is_tip20[token_id] && !old(is_tip20[token_id])
    ensures token_id < RESERVED_SIZE
    ensures target_has_prefix
    ensures read(is_tip20[token_id])
    ensures is_tip20[quote_id] && quote_has_prefix when !quote_is_zero
    // pathUSD alone is created with quote address(0): no completing path
    // creates it with a nonzero quote.
    ensures 0 == 1 when !quote_is_zero && token_id == PATH_USD_ID
    ensures usd_token[quote_id] when !quote_is_zero && currency == USD_CURRENCY
    ensures read(is_tip20[quote_id]) when !quote_is_zero
{
    require target_has_prefix else InvalidToken;
    require !is_tip20[token_id] else TokenAlreadyExists;
    if !quote_is_zero {
        require token_id != PATH_USD_ID else InvalidQuoteToken;
        require quote_has_prefix && is_tip20[quote_id] else InvalidQuoteToken;
        if currency == USD_CURRENCY {
            require usd_token[quote_id] else InvalidQuoteToken;
        }
    }
    require token_id < RESERVED_SIZE else AddressNotReserved;
    is_tip20[token_id] = true;
}
