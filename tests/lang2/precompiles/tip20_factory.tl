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
// The derived id is a hash the ledger cannot compute: it stays the extern
// derived_id[sender][salt] (declared u64: the id is 8 bytes of the hash), and
// the create ops key is_tip20 by that cell directly (a lang2 KEY_NODE), so
// they take no witness.
//
// lang2 version (docs/ARCHITECTURE.md, plus u64-valued externs, proposed to lang2):
// checked by the tl0 tlc built from lane/lang2 once its check.tl lands.
// examples/precompiles/tip20_factory.tl is the version the frozen Rust tlc
// checks (token_id as a WITNESS parameter).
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
extern derived_id: map[address][bytes32] u64;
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

// (The Rust-checked version's guard 'fresh: !is_tip20[token_id] before
// is_tip20' has no form here: create ops key is_tip20 by the derived id and
// create_token_reserved_address by its token_id parameter, and a guard is one
// condition for every op. Each op's TokenAlreadyExists check stays.)

op create_token(sender: address, salt: bytes32, quote_id: u64, currency: bytes32) {
    require !is_tip20[derived_id[sender][salt]] else TokenAlreadyExists;
    require quote_has_prefix && is_tip20[quote_id] else InvalidQuoteToken;
    if currency == USD_CURRENCY {
        require usd_token[quote_id] else InvalidQuoteToken;
    }
    require derived_id[sender][salt] >= RESERVED_SIZE else AddressReserved;
    is_tip20[derived_id[sender][salt]] = true;
}

// A non-empty logo URI is validated before create_token's checks.
op create_token_with_logo(sender: address, salt: bytes32, quote_id: u64, currency: bytes32, logo_uri: bytes32) {
    if logo_uri != EMPTY_STRING {
        require !logo_uri_too_long[logo_uri] else LogoURITooLong;
        require !logo_uri_invalid[logo_uri] else InvalidLogoURI;
    }
    require !is_tip20[derived_id[sender][salt]] else TokenAlreadyExists;
    require quote_has_prefix && is_tip20[quote_id] else InvalidQuoteToken;
    if currency == USD_CURRENCY {
        require usd_token[quote_id] else InvalidQuoteToken;
    }
    require derived_id[sender][salt] >= RESERVED_SIZE else AddressReserved;
    is_tip20[derived_id[sender][salt]] = true;
}

// pathUSD alone takes quote token address(0); every other quote must be a
// deployed TIP-20, USD for a USD token.
op create_token_reserved_address(token_id: u64, quote_id: u64, currency: bytes32) {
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
