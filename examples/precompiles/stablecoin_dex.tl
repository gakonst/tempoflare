// Stablecoin DEX as a tl-ledger program: the state-changing surface of
// Tempo's reference node, crates/precompiles/src/stablecoin_dex/
// {mod,dispatch,orderbook}.rs in tempoxyz/tempo at 18679029 (latest fork:
// T12+, so no per-level total_liquidity; T8+ book ids; T5+ flips in place;
// T4+ pause checks on internal-balance paths).
//
// Ops -> reference (mod.rs):
//   create_pair        StablecoinDEX::create_pair
//   set_book_index     StablecoinDEX::set_book_index + book_key_for_index + book_key_index
//   place_ask/_bid     StablecoinDEX::place (isBid false/true) + validate_or_create_pair,
//                      decrement_balance_or_transfer_from, increment_next_order_id,
//                      commit_order_to_book (order record only)  
//   place_flip_ask/_bid StablecoinDEX::place_flip (internal_balance_only = false,
//                      as dispatch passes)                       
//   cancel             StablecoinDEX::cancel + cancel_active_order (refund only)
//   cancel_stale_order StablecoinDEX::cancel_stale_order + is_maker_authorized
//                      (WITNESS maker)
//   withdraw_base/_quote StablecoinDEX::withdraw (token = base / quote)
//   swap_exact_in_bid  StablecoinDEX::swap_exact_amount_in(base -> quote) whose walk
//                      ends inside the best bid: find_trade_path,
//                      validate_and_build_route, decrement_balance_or_transfer_from,
//                      one step_exact_in + settle_fill (partial_fill_order or
//                      fill_order of a non-flip order), transfer   (WITNESS id, maker)
//   swap_exact_out_ask StablecoinDEX::swap_exact_amount_out(quote -> base) whose walk
//                      ends inside the best ask (step_exact_out)  (WITNESS id, maker)
//
// Conventions (as tip20.tl): sender is msg.sender; each op checks in the
// reference's order with its error variant names (StablecoinDEXError, and
// TIP20Error for the tokens' own checks); events are not state. A require
// whose error the reference never returns checks a WITNESS or marks a
// modelling bound: WitnessMismatch (a witness parameter differs from the
// value the reference derives), MultiOrderWalk (the trade would walk on to the
// next resting order: one op is one order's fill step, the walk is a loop),
// FlipNotModelled (a full fill of a flip order runs flip_in_place).
//
// Model: one book, base BASE against its quote QUOTE (pathUSD), with book key
// BOOK; create_pair and set_book_index act on any book key.
//   - balances[user][token] for the pair's two tokens: base_bal[user],
//     quote_bal[user];
//   - an order: order_maker[id][maker] (maker != 0 is liveness), remaining
//     base in ask_rem[id] (asks) or bid_rem[id] (bids), flip flag. A bid's
//     escrowed quote, base_to_quote(amount, tick, Up) at placement, is
//     bid_escrow[id]; fills pay out of it, and what is left when the order
//     goes (refund base_to_quote(remaining, tick, Up), or nothing on a full
//     fill) is rounding dust the DEX keeps;
//   - escrow conservation: sum(base_bal) + sum(ask_rem) is the DEX's base
//     liability, sum(quote_bal) + sum(bid_escrow) its quote liability; every
//     TIP-20 transfer into or out of the DEX moves the liability by the same
//     amount (the DEX's base balance equals its base liability; its quote
//     balance is the quote liability plus dust). Both stay under TIP-20's
//     u128 supply cap;
//   - order keys are orderId - 1: order_seq is max(next_order_id, 1) - 1,
//     the next order's key (the reference reads next_order_id as at least
//     1), so a place writes order_*[order_seq] and then increments it;
//     order ids are u128 in the reference, u64 here;
//   - book_keys.len(); a book's
//     BookId index + 1 is book_pos[key] (0: no book), set at creation (T8+).
// Prices: tick_to_price/base_to_quote/quote_to_base multiply and divide, which
// v0 lacks, so price-derived amounts are witness parameters checked by the
// extern verdict price_ok[order id]. Ticks are u64 offsets t = tick + 32768
// (i16 -> [0, 65535]); MIN_TICK..MAX_TICK is [30768, 34768]; tick % 10 is the
// extern misaligned[t]. Ticks and flip ticks enter only the price verdicts
// and the left-out book structure, so orders do not store them.
//
// tests/precompiles-dex/stablecoin_dex_v2.tl is the lang2 version with the
// order book (linked lists, tick list, best ticks, flip_in_place).
//
// Left out: the per-tick doubly linked order lists (head/tail/prev/next),
// tick bitmaps and best_bid/best_ask ticks (their keys come from u256 cells,
// and next_initialized_tick is a bitmap scan, a loop); multi-order walks and
// multi-hop routes (loops); flip_in_place on full fills; TIP-1060 DEX
// storage credits; AccountKeychain spending limits and TIP-1028 receive-policy
// diversion inside TIP-20 transfers (as tip20.tl); Recipient::validate of
// msg.sender payees (msg.sender is never zero or a TIP-20 address); u128 ABI
// decoding of amounts (a larger amount fails InsufficientBalance instead).

ledger stablecoin_dex;

const DEX: address = 0xdec0000000000000000000000000000000000000;
const BASE: address = 0x20c0000000000000000000000000000000000001;
const QUOTE: address = 0x20c0000000000000000000000000000000000000;
// compute_book_key(BASE, QUOTE).
const BOOK: bytes32 = 0x1;
const MIN_ORDER_AMOUNT: u256 = 100000000;
const MIN_T: u64 = 30768;
const MAX_T: u64 = 34768;
const U32_MAX: u256 = 4294967295;
const U64_MAX: u256 = 18446744073709551615;

state base_bal: map[address] u256;
state quote_bal: map[address] u256;
state base_bal_total: u256;
state quote_bal_total: u256;
state ask_rem: map[u64] u256;
state bid_rem: map[u64] u256;
state bid_escrow: map[u64] u256;
state ask_total: u256;
state bid_total: u256;
state order_maker: map[u64][address] bool;
state order_flip: map[u64] bool;
// max(next_order_id, 1) - 1: the next order's key (see header).
state order_seq: u256;
state book_keys_len: u256;
state book_pos: map[bytes32] u256;

// Tokens: pause flags and TIP-403 transfer verdicts,
// ok[from][to] = ensure_transfer_authorized(from, to) passes.
extern paused: map[address] bool;
extern base_ok: map[address][address] bool;
extern quote_ok: map[address][address] bool;
// is_maker_authorized's role verdicts (sender on the escrow token,
// recipient on the payout token).
extern base_may_send: map[address] bool;
extern base_may_receive: map[address] bool;
extern quote_may_send: map[address] bool;
extern quote_may_receive: map[address] bool;
// TIP-20 _transfer: the user's wallet holds less than this call pulls.
extern base_wallet_short: map[address] bool;
extern quote_wallet_short: map[address] bool;
// create_pair: TIP20Factory.is_tip20(base); validate_usd_currency of base,
// then of its quote token.
extern is_tip20: map[address] bool;
extern pair_not_usd: map[address] bool;
// This call's price witnesses are the reference's base_to_quote /
// quote_to_base values for the order (keyed by its id).
extern price_ok: map[u64] bool;
// tick % TICK_SPACING != 0 for the offset tick.
extern misaligned: map[u64] bool;

invariant base_cap: base_bal_total + ask_total <= max_u128;
invariant quote_cap: quote_bal_total + bid_total <= max_u128;
invariant base_internal: sum(base_bal) == base_bal_total;
invariant base_escrow: sum(ask_rem) == ask_total;
invariant quote_internal: sum(quote_bal) == quote_bal_total;
invariant quote_escrow: sum(bid_escrow) == bid_total;
invariant books_bound: book_keys_len <= 4294967295;
invariant seq_bound: order_seq <= 18446744073709551615;
// Step invariants (docs/PROPERTIES.md): hold across every op.
invariant seq_mono: old(order_seq) <= order_seq;
// book_keys only grows (create_pair / validate_or_create_pair push), and a
// book's index, set at creation, never changes (T8+).
invariant books_mono: old(book_keys_len) <= book_keys_len;
invariant book_once[k: bytes32]: book_pos[k] == old(book_pos[k]) when old(book_pos[k]) >= 1;

// Withdrawals and swap payouts leave only unpaused tokens; the internal
// balance totals drop only on paths that checked the token's pause flag or
// moved the balance into escrow.

// --- pairs ---------------------------------------------------------------------

op create_pair(base: address, book: bytes32)
    // book_keys.push(key); book's index + 1 recorded once.
    modifies book_pos[book], book_keys_len
    ensures book_pos[book] == old(book_keys_len) + 1 && book_keys_len == old(book_keys_len) + 1 && old(book_pos[book]) == 0 && is_tip20[base] && !pair_not_usd[base]
    // Liveness (mod.rs:create_pair): its four checks; book_keys.push fails
    // at u32::MAX entries (storage/types/vec.rs push).
    completes when is_tip20[base] && !pair_not_usd[base] && book_pos[book] == 0 && book_keys_len < U32_MAX
{
    require is_tip20[base] else InvalidBaseToken;
    require !pair_not_usd[base] else InvalidCurrency;
    require book_pos[book] == 0 else PairAlreadyExists;
    require book_keys_len < U32_MAX else UnderOverflow;
    book_pos[book] = book_keys_len + 1;
    book_keys_len += 1;
}

// book_key_for_index(index) is book_keys[index] (PairDoesNotExist past the
// end); from T8 every book gets its index at creation and nothing changes it,
// so book_key_index of that key is index itself and the op is a no-op.
op set_book_index(index: u64)
    // Liveness (book_key_for_index): only an index past the end fails.
    completes when index < book_keys_len
    reverts when index >= book_keys_len
{
    require index < book_keys_len else PairDoesNotExist;
}

// --- place ---------------------------------------------------------------------

op place_ask(sender: address, amount: u256, tick: u64)
    // place: validates tick and size, checks the non-escrow token (quote)
    // DEX -> sender and the escrow token sender -> DEX, escrows amount base
    // (internal balance first) and stores the order under the next key.
    modifies base_bal[sender], base_bal_total, order_maker[order_seq][sender], ask_rem[order_seq], ask_total, order_seq, book_pos[BOOK], book_keys_len
    ensures order_seq == old(order_seq) + 1 && ask_total == old(ask_total) + amount
    ensures amount >= MIN_ORDER_AMOUNT && tick >= MIN_T && tick <= MAX_T && !misaligned[tick] && quote_ok[DEX][sender] && !paused[QUOTE]
    ensures base_ok[sender][DEX] && !paused[BASE] && book_pos[BOOK] > 0
    ensures base_bal[sender] == old(base_bal[sender]) - amount when base_bal[sender] >= amount
    ensures base_bal[sender] == 0 when base_bal[sender] < amount
    // Liveness (mod.rs:place, internal-balance route): tick in [MIN_TICK,
    // MAX_TICK] inclusive and aligned, amount >= MIN_ORDER_AMOUNT inclusive,
    // quote DEX -> sender authorized and unpaused (T4+), base sender -> DEX
    // authorized and unpaused, escrow from the internal balance;
    // book_keys_len < U32_MAX stands for validate_or_create_pair's push and
    // order_seq < U64_MAX for the model's u64 order id.
    completes when book_keys_len < U32_MAX && tick >= MIN_T && tick <= MAX_T && !misaligned[tick] && amount >= MIN_ORDER_AMOUNT && quote_ok[DEX][sender] && !paused[QUOTE] && base_ok[sender][DEX] && !paused[BASE] && base_bal[sender] >= amount && order_seq < U64_MAX
    // Reverts (decrement_balance_or_transfer_from): a shortfall the wallet cannot cover.
    reverts when base_bal[sender] < amount && base_wallet_short[sender]
{
    // validate_or_create_pair: BASE is a USD TIP-20 whose quote is pathUSD
    // (fixed at token creation), so only the book_keys push can fail.
    if book_pos[BOOK] > 0 {
    } else {
        require book_keys_len < U32_MAX else UnderOverflow;
    }
    require tick >= MIN_T && tick <= MAX_T else TickOutOfBounds;
    require !misaligned[tick] else InvalidTick;
    require amount >= MIN_ORDER_AMOUNT else BelowMinimumOrderSize;
    // Non-escrow token (quote): DEX -> sender authorized, unpaused (T4+).
    require quote_ok[DEX][sender] else PolicyForbids;
    require !paused[QUOTE] else ContractPaused;
    // decrement_balance_or_transfer_from(sender, base, amount, true).
    require base_ok[sender][DEX] else PolicyForbids;
    require !paused[BASE] else ContractPaused;
    if base_bal[sender] < amount {
        require !base_wallet_short[sender] && amount - base_bal[sender] <= max_u128 - base_bal_total - ask_total else InsufficientBalance;
    }
    require order_seq < U64_MAX else UnderOverflow;
    if book_pos[BOOK] > 0 {
    } else {
        book_pos[BOOK] = book_keys_len + 1;
        book_keys_len += 1;
    }
    if base_bal[sender] < amount {
        base_bal_total -= base_bal[sender];
        base_bal[sender] = 0;
    } else {
        base_bal_total -= amount;
        base_bal[sender] -= amount;
    }
    order_maker[order_seq][sender] = true;
    ask_rem[order_seq] += amount;
    ask_total += amount;
    order_seq += 1;
}

op place_bid(sender: address, amount: u256, tick: u64, quote_amount: u256)
    // As place_ask, escrowing quote_amount = base_to_quote(amount, tick, Up).
    modifies quote_bal[sender], quote_bal_total, order_maker[order_seq][sender], bid_rem[order_seq], bid_escrow[order_seq], bid_total, order_seq, book_pos[BOOK], book_keys_len
    ensures order_seq == old(order_seq) + 1 && bid_total == old(bid_total) + quote_amount
    ensures amount >= MIN_ORDER_AMOUNT && quote_amount <= max_u128 && tick >= MIN_T && tick <= MAX_T && !misaligned[tick] && base_ok[DEX][sender]
    ensures !paused[BASE] && quote_ok[sender][DEX] && !paused[QUOTE] && book_pos[BOOK] > 0
    ensures quote_bal[sender] == old(quote_bal[sender]) - quote_amount when quote_bal[sender] >= quote_amount
    ensures quote_bal[sender] == 0 when quote_bal[sender] < quote_amount
    // Reverts (decrement_balance_or_transfer_from): a shortfall the wallet cannot cover.
    reverts when quote_bal[sender] < quote_amount && quote_wallet_short[sender]
    // Liveness: as place_ask, escrowing quote_amount = base_to_quote(amount,
    // tick, Up), which reverts past u128 (price_ok: the witness is right).
    completes when book_keys_len < U32_MAX && tick >= MIN_T && tick <= MAX_T && !misaligned[tick] && amount >= MIN_ORDER_AMOUNT && quote_amount <= max_u128 && price_ok[order_seq] && base_ok[DEX][sender] && !paused[BASE] && quote_ok[sender][DEX] && !paused[QUOTE] && quote_bal[sender] >= quote_amount && order_seq < U64_MAX
{
    // validate_or_create_pair: BASE is a USD TIP-20 whose quote is pathUSD
    // (fixed at token creation), so only the book_keys push can fail.
    if book_pos[BOOK] > 0 {
    } else {
        require book_keys_len < U32_MAX else UnderOverflow;
    }
    require tick >= MIN_T && tick <= MAX_T else TickOutOfBounds;
    require !misaligned[tick] else InvalidTick;
    require amount >= MIN_ORDER_AMOUNT else BelowMinimumOrderSize;
    // base_to_quote(amount, tick, Up), None past u128 -> InsufficientBalance.
    require quote_amount <= max_u128 else InsufficientBalance;
    require price_ok[order_seq] else WitnessMismatch;
    // Non-escrow token (base).
    require base_ok[DEX][sender] else PolicyForbids;
    require !paused[BASE] else ContractPaused;
    // decrement_balance_or_transfer_from(sender, quote, quote_amount, true).
    require quote_ok[sender][DEX] else PolicyForbids;
    require !paused[QUOTE] else ContractPaused;
    if quote_bal[sender] < quote_amount {
        require !quote_wallet_short[sender] && quote_amount - quote_bal[sender] <= max_u128 - quote_bal_total - bid_total else InsufficientBalance;
    }
    require order_seq < U64_MAX else UnderOverflow;
    if book_pos[BOOK] > 0 {
    } else {
        book_pos[BOOK] = book_keys_len + 1;
        book_keys_len += 1;
    }
    if quote_bal[sender] < quote_amount {
        quote_bal_total -= quote_bal[sender];
        quote_bal[sender] = 0;
    } else {
        quote_bal_total -= quote_amount;
        quote_bal[sender] -= quote_amount;
    }
    order_maker[order_seq][sender] = true;
    // A fresh order id: its record is empty.
    bid_rem[order_seq] = amount;
    bid_escrow[order_seq] += quote_amount;
    bid_total += quote_amount;
    order_seq += 1;
}

// T5+ (TIP-1030): an ask's flip tick may equal its tick but not exceed it.
op place_flip_ask(sender: address, amount: u256, tick: u64, flip_tick: u64)
    // TIP-1030 (T5+): flip_tick in range, aligned and <= tick. (No modifies:
    // tlc allows 64 modifies entries per program; the write set is
    // place_ask's plus order_flip[order_seq].)
    ensures order_seq == old(order_seq) + 1 && ask_total == old(ask_total) + amount
    ensures flip_tick <= tick && flip_tick >= MIN_T && !misaligned[flip_tick] && amount >= MIN_ORDER_AMOUNT && tick <= MAX_T && !misaligned[tick]
    ensures quote_ok[DEX][sender] && !paused[QUOTE] && base_ok[sender][DEX] && !paused[BASE] && book_pos[BOOK] > 0
    ensures base_bal[sender] == old(base_bal[sender]) - amount when base_bal[sender] >= amount
    ensures base_bal[sender] == 0 when base_bal[sender] < amount
    // Reverts (decrement_balance_or_transfer_from): a shortfall the wallet cannot cover.
    reverts when base_bal[sender] < amount && base_wallet_short[sender]
{
    // validate_or_create_pair: BASE is a USD TIP-20 whose quote is pathUSD
    // (fixed at token creation), so only the book_keys push can fail.
    if book_pos[BOOK] > 0 {
    } else {
        require book_keys_len < U32_MAX else UnderOverflow;
    }
    require tick >= MIN_T && tick <= MAX_T else TickOutOfBounds;
    require !misaligned[tick] else InvalidTick;
    require flip_tick >= MIN_T && flip_tick <= MAX_T else TickOutOfBounds;
    require !misaligned[flip_tick] else InvalidFlipTick;
    require flip_tick <= tick else InvalidFlipTick;
    require amount >= MIN_ORDER_AMOUNT else BelowMinimumOrderSize;
    require quote_ok[DEX][sender] else PolicyForbids;
    require !paused[QUOTE] else ContractPaused;
    require base_ok[sender][DEX] else PolicyForbids;
    require !paused[BASE] else ContractPaused;
    if base_bal[sender] < amount {
        require !base_wallet_short[sender] && amount - base_bal[sender] <= max_u128 - base_bal_total - ask_total else InsufficientBalance;
    }
    require order_seq < U64_MAX else UnderOverflow;
    if book_pos[BOOK] > 0 {
    } else {
        book_pos[BOOK] = book_keys_len + 1;
        book_keys_len += 1;
    }
    if base_bal[sender] < amount {
        base_bal_total -= base_bal[sender];
        base_bal[sender] = 0;
    } else {
        base_bal_total -= amount;
        base_bal[sender] -= amount;
    }
    order_maker[order_seq][sender] = true;
    order_flip[order_seq] = true;
    ask_rem[order_seq] += amount;
    ask_total += amount;
    order_seq += 1;
}

// T5+: a bid's flip tick may equal its tick but not be below it.
op place_flip_bid(sender: address, amount: u256, tick: u64, flip_tick: u64, quote_amount: u256)
    // TIP-1030 (T5+): flip_tick in range, aligned and >= tick. (No modifies:
    // as place_flip_ask; the write set is place_bid's plus order_flip.)
    ensures order_seq == old(order_seq) + 1 && bid_total == old(bid_total) + quote_amount
    ensures flip_tick >= tick && flip_tick <= MAX_T && !misaligned[flip_tick] && amount >= MIN_ORDER_AMOUNT && quote_amount <= max_u128 && tick >= MIN_T
    ensures !misaligned[tick] && base_ok[DEX][sender] && !paused[BASE] && quote_ok[sender][DEX] && !paused[QUOTE] && book_pos[BOOK] > 0
    ensures quote_bal[sender] == old(quote_bal[sender]) - quote_amount when quote_bal[sender] >= quote_amount
    ensures quote_bal[sender] == 0 when quote_bal[sender] < quote_amount
    // Reverts (decrement_balance_or_transfer_from): a shortfall the wallet cannot cover.
    reverts when quote_bal[sender] < quote_amount && quote_wallet_short[sender]
{
    // validate_or_create_pair: BASE is a USD TIP-20 whose quote is pathUSD
    // (fixed at token creation), so only the book_keys push can fail.
    if book_pos[BOOK] > 0 {
    } else {
        require book_keys_len < U32_MAX else UnderOverflow;
    }
    require tick >= MIN_T && tick <= MAX_T else TickOutOfBounds;
    require !misaligned[tick] else InvalidTick;
    require flip_tick >= MIN_T && flip_tick <= MAX_T else TickOutOfBounds;
    require !misaligned[flip_tick] else InvalidFlipTick;
    require flip_tick >= tick else InvalidFlipTick;
    require amount >= MIN_ORDER_AMOUNT else BelowMinimumOrderSize;
    require quote_amount <= max_u128 else InsufficientBalance;
    require price_ok[order_seq] else WitnessMismatch;
    require base_ok[DEX][sender] else PolicyForbids;
    require !paused[BASE] else ContractPaused;
    require quote_ok[sender][DEX] else PolicyForbids;
    require !paused[QUOTE] else ContractPaused;
    if quote_bal[sender] < quote_amount {
        require !quote_wallet_short[sender] && quote_amount - quote_bal[sender] <= max_u128 - quote_bal_total - bid_total else InsufficientBalance;
    }
    require order_seq < U64_MAX else UnderOverflow;
    if book_pos[BOOK] > 0 {
    } else {
        book_pos[BOOK] = book_keys_len + 1;
        book_keys_len += 1;
    }
    if quote_bal[sender] < quote_amount {
        quote_bal_total -= quote_bal[sender];
        quote_bal[sender] = 0;
    } else {
        quote_bal_total -= quote_amount;
        quote_bal[sender] -= quote_amount;
    }
    order_maker[order_seq][sender] = true;
    order_flip[order_seq] = true;
    // A fresh order id: its record is empty.
    bid_rem[order_seq] = amount;
    bid_escrow[order_seq] += quote_amount;
    bid_total += quote_amount;
    order_seq += 1;
}

// --- cancel --------------------------------------------------------------------

// refund: base_to_quote(remaining, tick, Up) for a bid (ignored for an ask).
op cancel(sender: address, id: u64, refund: u256)
    // Only the maker cancels; the order is deleted and its escrow refunded
    // to the maker's internal balance (a bid: base_to_quote(remaining, Up),
    // the rest of the escrow is dust).
    modifies quote_bal[sender], quote_bal_total, bid_total, bid_escrow[id], bid_rem[id], base_bal[sender], base_bal_total, ask_total, ask_rem[id], order_maker[id][sender], order_flip[id]
    ensures bid_rem[id] == 0 && !order_maker[id][sender] && !order_flip[id] && old(order_maker[id][sender])
    ensures quote_bal[sender] == old(quote_bal[sender]) + refund && bid_escrow[id] == 0 && bid_total == old(bid_total) - old(bid_escrow[id]) && price_ok[id] when bid_rem[id] > 0
    ensures ask_rem[id] == 0 && base_bal[sender] == old(base_bal[sender]) + old(ask_rem[id]) && ask_total == old(ask_total) - old(ask_rem[id]) when bid_rem[id] == 0
    // Liveness (mod.rs:cancel): a live order (nonzero maker, remaining > 0)
    // whose maker is the sender; the refund itself cannot fail.
    completes when bid_rem[id] > 0 && order_maker[id][sender] && price_ok[id] && refund <= bid_escrow[id]
    completes when bid_rem[id] == 0 && ask_rem[id] > 0 && order_maker[id][sender]
    reverts when !order_maker[id][sender]
    reverts when bid_rem[id] == 0 && ask_rem[id] == 0
{
    if bid_rem[id] > 0 {
        require order_maker[id][sender] else Unauthorized;
        require price_ok[id] && refund <= bid_escrow[id] else WitnessMismatch;
        quote_bal[sender] += refund;
        quote_bal_total += refund;
        bid_total -= bid_escrow[id];
        bid_escrow[id] = 0;
        bid_rem[id] = 0;
    } else {
        require ask_rem[id] > 0 else OrderDoesNotExist;
        require order_maker[id][sender] else Unauthorized;
        base_bal[sender] += ask_rem[id];
        base_bal_total += ask_rem[id];
        ask_total -= ask_rem[id];
        ask_rem[id] = 0;
    }
    order_maker[id][sender] = false;
    order_flip[id] = false;
}

// Anyone may cancel an order whose maker the escrow token's policy no longer
// lets send, or (T4+) the payout token's no longer lets receive.
op cancel_stale_order(id: u64, maker: address, refund: u256)
    // Anyone, but only for a stale order: the maker may not send the
    // escrow token or (T4+) may not receive the payout token.
    modifies quote_bal[maker], quote_bal_total, bid_total, bid_escrow[id], bid_rem[id], base_bal[maker], base_bal_total, ask_total, ask_rem[id], order_maker[id][maker], order_flip[id]
    ensures bid_rem[id] == 0 && !order_maker[id][maker] && !order_flip[id] && old(order_maker[id][maker])
    ensures quote_bal[maker] == old(quote_bal[maker]) + refund && bid_escrow[id] == 0 && bid_total == old(bid_total) - old(bid_escrow[id]) && price_ok[id] when bid_rem[id] > 0
    ensures !base_may_receive[maker] when bid_rem[id] > 0 && quote_may_send[maker]
    ensures ask_rem[id] == 0 && base_bal[maker] == old(base_bal[maker]) + old(ask_rem[id]) && ask_total == old(ask_total) - old(ask_rem[id]) when bid_rem[id] == 0
    ensures !quote_may_receive[maker] when bid_rem[id] == 0 && base_may_send[maker]
    // Liveness (mod.rs:cancel_stale_order + is_maker_authorized): a live order
    // whose maker may not send its escrow token is stale (T4+'s payout check
    // only adds stale orders; the ensures above state the converse).
    completes when bid_rem[id] > 0 && order_maker[id][maker] && price_ok[id] && refund <= bid_escrow[id] && !quote_may_send[maker]
    completes when bid_rem[id] == 0 && ask_rem[id] > 0 && order_maker[id][maker] && !base_may_send[maker]
{
    if bid_rem[id] > 0 {
        // WITNESS: maker is the order's maker.
        require order_maker[id][maker] else WitnessMismatch;
        if quote_may_send[maker] {
            require !base_may_receive[maker] else OrderNotStale;
        }
        require price_ok[id] && refund <= bid_escrow[id] else WitnessMismatch;
        quote_bal[maker] += refund;
        quote_bal_total += refund;
        bid_total -= bid_escrow[id];
        bid_escrow[id] = 0;
        bid_rem[id] = 0;
    } else {
        require ask_rem[id] > 0 else OrderDoesNotExist;
        require order_maker[id][maker] else WitnessMismatch;
        if base_may_send[maker] {
            require !quote_may_receive[maker] else OrderNotStale;
        }
        base_bal[maker] += ask_rem[id];
        base_bal_total += ask_rem[id];
        ask_total -= ask_rem[id];
        ask_rem[id] = 0;
    }
    order_maker[id][maker] = false;
    order_flip[id] = false;
}

// --- withdraw (transfer(token, user, amount) out of the DEX) ------------------

op withdraw_base(sender: address, amount: u256)
    modifies base_bal[sender], base_bal_total
    ensures base_bal[sender] == old(base_bal[sender]) - amount && base_bal_total == old(base_bal_total) - amount && !paused[BASE] && base_ok[DEX][sender]
{
    require amount <= base_bal[sender] else InsufficientBalance;
    require !paused[BASE] else ContractPaused;
    require base_ok[DEX][sender] else PolicyForbids;
    base_bal[sender] -= amount;
    base_bal_total -= amount;
}

op withdraw_quote(sender: address, amount: u256)
    modifies quote_bal[sender], quote_bal_total
    ensures quote_bal[sender] == old(quote_bal[sender]) - amount && quote_bal_total == old(quote_bal_total) - amount && !paused[QUOTE] && quote_ok[DEX][sender]
{
    require amount <= quote_bal[sender] else InsufficientBalance;
    require !paused[QUOTE] else ContractPaused;
    require quote_ok[DEX][sender] else PolicyForbids;
    quote_bal[sender] -= amount;
    quote_bal_total -= amount;
}

// --- swaps: one order's fill step ----------------------------------------------

// Sell amount_in base into the best bid (id, its maker): the taker gets
// quote_out = base_to_quote(amount_in, tick, Down) from the bid's escrow and
// the maker gets amount_in base.
op swap_exact_in_bid(sender: address, maker: address, id: u64, amount_in: u256, min_out: u256, quote_out: u256)
    // The taker's amount_in base goes to the bid's maker; the taker gets
    // quote_out >= min_out out of the bid's escrow.
    modifies base_bal[sender], base_bal[maker], base_bal_total, bid_escrow[id], bid_total, order_maker[id][maker], bid_rem[id]
    ensures bid_rem[id] == old(bid_rem[id]) - amount_in && quote_out >= min_out && !paused[BASE] && !paused[QUOTE] && base_ok[sender][DEX] && quote_ok[DEX][sender]
    ensures old(order_maker[id][maker]) && book_pos[BOOK] > 0
    ensures base_bal[maker] == old(base_bal[maker]) + amount_in when maker != sender
    ensures base_bal[sender] == old(base_bal[sender]) - amount_in when maker != sender && base_bal[sender] >= amount_in
    ensures base_bal[sender] == 0 when maker != sender && base_bal[sender] < amount_in
    ensures base_bal[sender] == old(base_bal[sender]) when maker == sender && base_bal[sender] >= amount_in
    ensures bid_escrow[id] == old(bid_escrow[id]) - quote_out && bid_total == old(bid_total) - quote_out && order_maker[id][maker] when amount_in < bid_rem[id]
    ensures bid_escrow[id] == 0 && bid_total == old(bid_total) - old(bid_escrow[id]) && !order_maker[id][maker] when amount_in == bid_rem[id]
    // (Success needs 13 atoms, past the checker's 8: no completes clause.)
    // Reverts (decrement_balance_or_transfer_from): a shortfall the wallet cannot cover.
    reverts when base_bal[sender] < amount_in && base_wallet_short[sender]
{
    // validate_and_build_route: token_in unpaused (T3+), the pair exists.
    require !paused[BASE] else ContractPaused;
    require book_pos[BOOK] > 0 else PairDoesNotExist;
    // decrement_balance_or_transfer_from(sender, base, amount_in, false).
    require base_ok[sender][DEX] else PolicyForbids;
    if base_bal[sender] < amount_in {
        require !base_wallet_short[sender] && amount_in - base_bal[sender] <= max_u128 - base_bal_total - ask_total else InsufficientBalance;
    }
    // WITNESS: id is the best bid's head order, maker its maker.
    require bid_rem[id] > 0 && order_maker[id][maker] else WitnessMismatch;
    require amount_in <= bid_rem[id] else MultiOrderWalk;
    require price_ok[id] && quote_out <= bid_escrow[id] else WitnessMismatch;
    if amount_in == bid_rem[id] {
        require !order_flip[id] else FlipNotModelled;
    }
    require quote_out >= min_out else InsufficientOutput;
    // transfer(quote, sender, quote_out).
    require !paused[QUOTE] else ContractPaused;
    require quote_ok[DEX][sender] else PolicyForbids;
    if base_bal[sender] < amount_in {
        base_bal_total -= base_bal[sender];
        base_bal[sender] = 0;
    } else {
        base_bal_total -= amount_in;
        base_bal[sender] -= amount_in;
    }
    base_bal[maker] += amount_in;
    base_bal_total += amount_in;
    bid_escrow[id] -= quote_out;
    bid_total -= quote_out;
    if amount_in == bid_rem[id] {
        // fill_order: the order is deleted; its escrow's rest is dust.
        bid_total -= bid_escrow[id];
        bid_escrow[id] = 0;
        order_maker[id][maker] = false;
    }
    bid_rem[id] -= amount_in;
}

// Buy amount_out base from the best ask (id, its maker): the taker pays
// amount_in = base_to_quote(amount_out, tick, Up), all of it to the maker.
op swap_exact_out_ask(sender: address, maker: address, id: u64, amount_out: u256, max_in: u256, amount_in: u256)
    // The taker pays amount_in <= max_in quote, all to the ask's maker, and
    // gets amount_out base out of the ask.
    modifies quote_bal[maker], quote_bal[sender], quote_bal_total, order_maker[id][maker], ask_rem[id], ask_total
    ensures ask_rem[id] == old(ask_rem[id]) - amount_out && ask_total == old(ask_total) - amount_out && amount_in <= max_in && !paused[BASE] && !paused[QUOTE] && quote_ok[sender][DEX]
    ensures base_ok[DEX][sender] && old(order_maker[id][maker]) && book_pos[BOOK] > 0
    ensures quote_bal[maker] == old(quote_bal[maker]) + amount_in when maker != sender
    ensures quote_bal[sender] == old(quote_bal[sender]) - amount_in when maker != sender && quote_bal[sender] >= amount_in
    ensures quote_bal[sender] == 0 when maker != sender && quote_bal[sender] < amount_in
    ensures quote_bal[sender] == old(quote_bal[sender]) when maker == sender
    ensures !order_maker[id][maker] when amount_out == ask_rem[id]
    ensures order_maker[id][maker] when amount_out < ask_rem[id]
    // (Success needs 12 atoms, past the checker's 8: no completes clause.)
    // Reverts (decrement_balance_or_transfer_from): a shortfall the wallet cannot cover.
    reverts when sender != maker && quote_bal[sender] < amount_in && quote_wallet_short[sender]
{
    require !paused[QUOTE] else ContractPaused;
    require book_pos[BOOK] > 0 else PairDoesNotExist;
    // WITNESS: id is the best ask's head order, maker its maker.
    require ask_rem[id] > 0 && order_maker[id][maker] else WitnessMismatch;
    require amount_out <= ask_rem[id] else MultiOrderWalk;
    require price_ok[id] && amount_in <= max_u128 else WitnessMismatch;
    if amount_out == ask_rem[id] {
        require !order_flip[id] else FlipNotModelled;
    }
    require amount_in <= max_in else MaxInputExceeded;
    // The fill pays the maker before the taker pays (swap_exact_amount_out
    // fills, then decrement_balance_or_transfer_from(sender, quote,
    // amount_in, false)): a maker taking its own ask pays from that credit.
    require quote_ok[sender][DEX] else PolicyForbids;
    if sender != maker && quote_bal[sender] < amount_in {
        require !quote_wallet_short[sender] && amount_in - quote_bal[sender] <= max_u128 - quote_bal_total - bid_total else InsufficientBalance;
    }
    // transfer(base, sender, amount_out).
    require !paused[BASE] else ContractPaused;
    require base_ok[DEX][sender] else PolicyForbids;
    quote_bal[maker] += amount_in;
    quote_bal_total += amount_in;
    if quote_bal[sender] < amount_in {
        quote_bal_total -= quote_bal[sender];
        quote_bal[sender] = 0;
    } else {
        quote_bal_total -= amount_in;
        quote_bal[sender] -= amount_in;
    }
    if amount_out == ask_rem[id] {
        order_maker[id][maker] = false;
    }
    ask_rem[id] -= amount_out;
    ask_total -= amount_out;
}
