// Stablecoin DEX, node-bound (gen0): the selectors of Tempo's StablecoinDEX
// (crates/precompiles/src/stablecoin_dex/{mod,dispatch}.rs) that the node
// runs from this program, over the reference's real storage layout, one
// slice at a time; node/pc_dex.tl keeps the rest (node abi_group PA_DEX
// else np_dex_rest). examples/precompiles/stablecoin_dex.tl is the one-book
// model of the state-changing surface the oracle checks; this program binds
// storage, so its cells are the reference's fields:
//   slot 2 balances: Mapping<Address, Mapping<Address, u128>>
//   slot 3 next_order_id: u128
//   slot 5 dex_storage_credits: Mapping<Address, u64>
// Slice 1: the constant views (MIN_TICK .. MAX_PRICE), nextOrderId and
// balanceOf. A u128 field reads as u128::from_word (Panic(0x11) above it);
// a view returns its value as a full ABI word.
// Slice 2: withdraw(token, amount) (mod.rs withdraw, dispatch's mutate):
// preserve_storage_credits first (the host input kept), the balance read, its
// check, sub_balance's own read and write, then the TIP-20 transfer from
// the DEX to the user (node emit, after the write).
// Slice 3: books(pairKey) (mod.rs books: a plain read of the Orderbook at
// slot 0, no existence check): base (word 0), quote (word 1) and the best
// bid and ask ticks (word 4: int16 at bytes 30..31 and 28..29, below the
// book id), the ticks sign-extended to their ABI words.
// Slice 4: tickToPrice(int16) (mod.rs, orderbook.rs): price = 100000 +
// tick; from T2 a tick not a multiple of TICK_SPACING is InvalidTick. A tick
// arrives as its 16 low bits (two's complement), as alloy's int16 before T11
// (np_abi_ok checks the rest). Word 4 is read whole
// and split here, so the program stays unpacked (withdraw's bool host input
// needs that: gen0 orders it against no pending packed writes).
// Slice 5: priceToTick(uint32) (mod.rs price_to_tick): outside MIN_PRICE ..
// MAX_PRICE, TickOutOfBounds with the computed (price as i32 - 100000) as
// i16, a let the revert declares (node revert ERR = SEL (let NAME)); from T2
// a price not a multiple of TICK_SPACING is InvalidTick; else the tick
// price - 100000 as an int16 word. A price arrives as its 4 low bytes, as
// alloy's uint32 before T11.
// Slice 6: storageCredits(user) (T7+, mod.rs storage_credits): the user's
// TIP-1060 DEX credits, a u64 read with from_word (Panic(0x11) above it).
// Slice 7 (T8+): bookIndexForKey(key) (mod.rs book_key_index: the book read
// whole, its words 0, 1 and 4, PairDoesNotExist when its base is zero,
// then book_id's 1-based index, bytes 4..7 from the low end of word 4, as
// (bool, uint32)) and bookKeyForIndex(index) (book_key_for_index, Vec::at
// of book_keys at slot 4: its length, Panic(0x11) past u32, then
// PairDoesNotExist at or past it, else element index).
// Slice 9: createPair(base) (mod.rs create_pair, a mutate) and place's
// auto-create (node entry create_pair): the abi's witness key, which
// np_dex_cp_key computes after preserve_storage_credits (as the abi's
// other mutates, first) by the reference's checks before the book
// (TIP20Factory::is_tip20 of base, its quote_token, both currencies USD and
// the quote a TIP-20; dx_cp_pre, which place's auto-create runs too),
// compute_book_key, and the quote into pair_quote. The op reads the book
// whole (PairAlreadyExists when initialized), from T8 the book index
// (book_keys' length, its 0-based index + 1), writes the Orderbook's words
// 0, 1 and 4 (before T4 each loaded first, the field writes' group load,
// and word 4's bytes above the id kept; from T4 word 4 from zero), pushes the key (the length read again, the
// length + 1); np_dex_cp_push, a node emit after the op (place's
// auto-create calls it after the entry), stores the element and emits
// PairCreated(key, base, quote): stores of two slots and a log commute
// (gas, state and logs alike).
// Slice 8 (T8+): setBookIndex(index) (mod.rs set_book_index, a mutate:
// preserve_storage_credits first, the host input kept): book_key_for_index
// (as bookKeyForIndex), then book_key_index (the book read whole, as
// bookIndexForKey); a set index equal to it returns, any other is
// IndexAlreadySet; else book_id := index + 1, a packed field write (word 4
// loaded again, then stored with its other bytes).
// Slice 10: getOrder(orderId) (mod.rs get_order, order/storage.rs read):
// orders at slot 1 (a Mapping<u128, Order>: map[u128] cells keyed by the
// id, decoded as a uint128). From T8 slot 0 is
// loaded for its version byte (offset 31; past 2 the reference's Fatal,
// np_dex_order_version) and the record loaded again by its layout; before
// T8 the layout is legacy without that load. Legacy: 6 words, the stored
// order_id (word 0), maker (word 1), book key (word 2), is_bid, tick and
// amount (word 3), remaining and prev (word 4), next, is_flip and
// flip_tick (word 5). V1 and V2: maker, flags (bit 0 is_bid, bit 1
// is_flip), tick, flip_tick and (V2) book_index in word 0, amount and
// remaining (word 1), prev and next (word 2), the book key in word 3 (V1)
// or book_keys[book_index] (V2, as book_key_for_index: the length a
// checked u32 read, Panic(0x11) past it, PairDoesNotExist at or past it;
// book_index a cast over word 0, a map cell as the vec's key); their
// order_id is the requested one. The words are read
// as packed field cells, each word loaded once, the other layout's fields
// casts over the same words (word 0 also whole, its version byte, a load
// of its own; words 2 and 3 also as bytes32 book keys); packed fields are
// masked, as the reference's packed loads. Then OrderDoesNotExist for a
// zero maker or an order_id at or past next_order_id (at least 1). Ticks
// are int16 words, sign-extended.
// Slice 11: getTickLevel(base, tick, isBid) (mod.rs get_price_level): the
// book key from the base's quote token (the witness host: the base's TIP-20
// check, its quote_token read metered), then the level, Orderbook word 2
// (bids) or 3 (asks), a Mapping<i16, TickLevel> keyed by the tick's two
// bytes: head (word 0's low 16 bytes) and tail read together, and before
// T12 total_liquidity (word 1's low 16 bytes). From T12 the total is the
// sum of remaining over the level's orders, a walk from head along each
// order's next link, each order read in its book (read_in_book: from T8
// its word 0 for the version, then its layout's words, as getOrder's, V2
// without book_keys), the sum a checked u128 add (Panic(0x11)).
ledger stablecoin_dex_node;

// int16 ticks as ABI words: two's complement, sign-extended
const MIN_TICK_WORD: u256 = 115792089237316195423570985008687907853269984665640564039457584007913129637936;
const MAX_TICK: u256 = 2000;
const NO_TOKEN: address = 0;
const TICK_SPACING: u256 = 10;
const PRICE_SCALE: u256 = 100000;
const MIN_ORDER_AMOUNT: u256 = 100000000;
const MIN_PRICE: u256 = 98000;
const MAX_PRICE: u256 = 102000;
// 2^256 - 65536: an int16 below zero, stored as its 16-bit two's complement
// t, is the ABI word t + NEG16
// 2^256 - 100000: a price below PRICE_SCALE, less it, as an int16 ABI word
const NEG_SCALE: u256 = 115792089237316195423570985008687907853269984665640564039457584007913129539936;
const NEG16: u256 = 115792089237316195423570985008687907853269984665640564039457584007913129574400;

state book_base: map[bytes32] address;
state book_quote: map[bytes32] address;
// word 4 of the Orderbook: ticks and book id
state book_ticks: map[bytes32] u256;
state balances: map[address][address] u256;
state next_order_id: u256;
// book_keys (slot 4): its length and elements
state book_keys_len: u256;
state book_keys: map[u64] bytes32;
state dex_storage_credits: map[address] u256;
// an order record (slot 1, keyed by the id): word 0 whole (its
// version byte), the legacy layout's fields (ol_), the V1/V2 layout's
// (ov_, casts over the same words) and words 2 and 3 as book keys
state order_w0: map[u128] u256;
state ol_id: map[u128] u256;
state ol_maker: map[u128] u256;
state ol_bid: map[u128] u256;
state ol_tick: map[u128] u256;
state ol_amt: map[u128] u256;
state ol_rem: map[u128] u128;
state ol_prev: map[u128] u256;
state ol_next: map[u128] u128;
state ol_flip: map[u128] u256;
state ol_ftick: map[u128] u256;
state ov_maker: map[u128] u256;
state ov_meta: map[u128] u256;
state ov_tick: map[u128] u256;
state ov_ftick: map[u128] u256;
state ov_bidx: map[u128] u256;
state ov_amt: map[u128] u256;
state ov_rem: map[u128] u128;
state ov_prev: map[u128] u256;
state ov_next: map[u128] u128;
state order_k2: map[u128] bytes32;
state order_k3: map[u128] bytes32;
// a level of the book's bids (lvb_) or asks (lva_): head, tail and the
// total before T12
state lvb_head: map[bytes32][u64] u128;
state lvb_tail: map[bytes32][u64] u128;
state lvb_liq: map[bytes32][u64] u128;
state lva_head: map[bytes32][u64] u128;
state lva_tail: map[bytes32][u64] u128;
state lva_liq: map[bytes32][u64] u128;
// word 1's high bytes, never read: a cast beside the total makes it a
// packed field, masked as the reference's u128 load (not a checked word)
state lvb_lhi: map[bytes32][u64] u128;
state lva_lhi: map[bytes32][u64] u128;
// getTickLevel's walk: its first order, each order's next link, the total
state lv_first: u128;
state lv_next: u128;
state lv_total: u128;
// getOrder's return words
state o_maker: u256;
state o_tick: u256;
state o_amt: u256;
state o_rem: u256;
state o_prev: u256;
state o_next: u256;
state o_flip: u256;
state o_ftick: u256;
// the call's return word (a ghost, not storage)
state out: u256;
// books' return words
state out_base: address;
state out_quote: address;
state out_bid: u256;
state out_key: bytes32;
// preserve_storage_credits ran: a host input, read first, whose host step
// sets the DEX's storage-credit mode and fails as it does (never false)
extern kept: bool;
// before T2: no TICK_SPACING check on the tick views
extern pre_t2: bool;
// setBookIndex's witness: the key at its index, peeked by the host
extern book_key_at: bytes32;
// createPair's witness and the base's quote token, set by the host
extern pair_key_at: bytes32;
extern pair_quote: address;
extern pre_t4: bool;
extern pre_t8: bool;
// before T12 a level keeps its total_liquidity (getTickLevel)
extern pre_t12: bool;
// getTickLevel's witness: the book key from the base, set by the host
extern level_key_at: bytes32;
// pairKey's witness: keccak(token_a || token_b), set by the host
extern pair_key_of: bytes32;

// Ledger properties (docs/PROPERTIES.md), proven by tlc check on this
// program, the one the node's module is generated from.
// stablecoin_dex.tl's conservation (base_internal, quote_internal: the
// internal balances sum to their totals; base_escrow, quote_escrow: open
// orders' remainders sum to the escrow) has no counterpart here: this
// program keeps no totals and runs none of the ops that move value between
// balances and orders (place, cancel, swap and their fills stay the node's
// hand-written np_dex_rest), and withdraw's token transfer out of the DEX
// is the node's step after the op. What holds of the generated module is
// the weaker one-way fact: no op of it ever credits an internal balance
// (balance_down), and withdraw debits exactly the amount it hands the
// transfer. The pair list only grows, within its u32 length.
invariant balance_down[u: address][t: address]: balances[u][t] <= old(balances[u][t]);
invariant books_bound: book_keys_len <= 4294967295;
invariant books_mono: old(book_keys_len) <= book_keys_len;

op min_tick() {
    out = MIN_TICK_WORD;
}

op max_tick() {
    out = MAX_TICK;
}

op tick_spacing() {
    out = TICK_SPACING;
}

op price_scale() {
    out = PRICE_SCALE;
}

op min_order_amount() {
    out = MIN_ORDER_AMOUNT;
}

op min_price() {
    out = MIN_PRICE;
}

op max_price() {
    out = MAX_PRICE;
}

// next_order_id(): the stored id, at least 1 (mod.rs: read()?.max(1))
op get_next_order_id() {
    let id = next_order_id;
    if id == 0 {
        out = 1;
    } else {
        out = id;
    }
}

op balance_of(user: address, token: address) {
    out = balances[user][token];
}

// the book's words are read (into ghosts) before its check, as the
// reference's struct read
op book_index_for_key(key: bytes32) rollback {
    out_base = book_base[key];
    out_quote = book_quote[key];
    let w = book_ticks[key];
    require out_base != NO_TOKEN else PairDoesNotExist;
    let lo = w / 4294967296;
    let hi = lo / 4294967296;
    let id = lo - hi * 4294967296;
    if id > 0 {
        out_bid = 1;
        out = id - 1;
    } else {
        out_bid = 0;
        out = 0;
    }
}

op book_key_for_index(index: u64) {
    let n = book_keys_len;
    require index < n else PairDoesNotExist;
    out_key = book_keys[index];
}

// pair_key(token_a, token_b, key) (pairKey, a pure view): key the
// witness, the book key of the two tokens (compute_book_key)
op pair_key(token_a: address, token_b: address, key: bytes32) {
    out_key = key;
}

// create_pair(base, key): key the witness (see slice 9), pair_quote the
// base's quote token
op create_pair(base: address, key: bytes32) rollback
    modifies book_base[key], book_quote[key], book_ticks[key], book_keys_len, out, out_base, out_quote, out_key
    ensures book_base[key] == base && book_quote[key] == pair_quote && book_keys_len == old(book_keys_len) + 1
{
    out_base = book_base[key];
    out_quote = book_quote[key];
    let w = book_ticks[key];
    require out_base == NO_TOKEN else PairAlreadyExists;
    out = 0;
    if !pre_t8 {
        let len = book_keys_len;
        // a full Vec: the push below is the reference's Fatal
        require len < 4294967295 else VecFull;
        out = len + 1;
    }
    book_base[key] = base;
    book_quote[key] = pair_quote;
    if pre_t4 {
        // before T4 the struct store loads word 4 and keeps its bytes no
        // field holds (above the id); from T4 it stores the word from zero
        let w4 = book_ticks[key];
        let low = w4 - (w4 / 18446744073709551616) * 18446744073709551616;
        let high = w4 - low;
        require high <= max_u256 - 18446744073709551615 else Unreachable;
        book_ticks[key] = high + 2147450880 + out * 4294967296;
    } else {
        book_ticks[key] = 2147450880 + out * 4294967296;
    }
    // push: the length read again and its + 1 stored; book_keys[n] := key
    // is np_dex_cp_push's (see slice 9)
    let n = book_keys_len;
    // Vec::push at u32::MAX elements: the reference's Fatal (the length's
    // read is checked 4: Panic(0x11) past u32)
    require n < 4294967295 else VecFull;
    book_keys_len = n + 1;
    out_quote = pair_quote;
    out_key = key;
}

// set_book_index(index, key): key is the abi's witness, book_keys[index]
// as np_dex_sbi_key peeks it (unmetered; zero past the length); the op
// reads the length and the element metered, as the reference, and the
// element is the key. The id's field (bytes 4..7 from the low end of word
// 4) is replaced, the word's other bytes kept.
op set_book_index(index: u64, key: bytes32) rollback
    modifies book_ticks[key], out_base, out_quote
{
    require kept else Unreachable;
    let n = book_keys_len;
    require index < n else PairDoesNotExist;
    require key == book_keys[index] else Unreachable;
    out_base = book_base[key];
    out_quote = book_quote[key];
    let w = book_ticks[key];
    require out_base != NO_TOKEN else PairDoesNotExist;
    let lo = w / 4294967296;
    let id = lo - (lo / 4294967296) * 4294967296;
    if id > 0 {
        require id - 1 == index else IndexAlreadySet;
    } else {
        // the field write loads word 4 again; its id bytes cleared, the
        // index + 1 (below 2^32: index < n, a u32) cannot carry past them
        let w2 = book_ticks[key];
        let lo2 = w2 / 4294967296;
        let kept_w = w2 - (lo2 - (lo2 / 4294967296) * 4294967296) * 4294967296;
        require kept_w <= max_u256 - (index + 1) * 4294967296 else Unreachable;
        book_ticks[key] = kept_w + (index + 1) * 4294967296;
    }
}

op books(key: bytes32) {
    out_base = book_base[key];
    out_quote = book_quote[key];
    let w = book_ticks[key];
    let hi = w / 65536;
    let b = w - hi * 65536;
    if b >= 32768 {
        out_bid = b + NEG16;
    } else {
        out_bid = b;
    }
    let a = hi - (hi / 65536) * 65536;
    if a >= 32768 {
        out = a + NEG16;
    } else {
        out = a;
    }
}

op tick_to_price(tick: u64) {
    // tick % 10 == 0 for the signed tick s: s + 32770 is a multiple of 10
    // too (32770 is), and for s < 0 (tick = s + 65536) s + 32770 = tick - 32766
    if !pre_t2 {
        if tick >= 32768 {
            let shifted = tick - 32766;
            require shifted == (shifted / 10) * 10 else InvalidTick;
        } else {
            require tick == (tick / 10) * 10 else InvalidTick;
        }
    }
    if tick >= 32768 {
        out = tick + 34464;
    } else {
        out = tick + 100000;
    }
}

// priceToTick(uint32) (mod.rs price_to_tick): from T2 a price not a
// multiple of TICK_SPACING is InvalidTick; outside MIN_PRICE..MAX_PRICE it
// is TickOutOfBounds((price as i32 - 100000) as i16): the 16 low bits of
// price - 100000 (price + 31072, as 2^17 is 0 mod 2^16), sign-extended.
op price_to_tick(price: u64) {
    let s = price + 31072;
    let t16 = s - (s / 65536) * 65536;
    let tw = t16 + (t16 / 32768) * NEG16;
    require price >= MIN_PRICE else TickOutOfBounds;
    require price <= MAX_PRICE else TickOutOfBounds;
    if !pre_t2 {
        require price == (price / 10) * 10 else InvalidTick;
    }
    if price >= PRICE_SCALE {
        out = price - PRICE_SCALE;
    } else {
        out = price + NEG_SCALE;
    }
}

op storage_credits_of(user: address) {
    out = dex_storage_credits[user];
}

// get_order(id): the order record keyed by the id (see slice 10); out
// holds the version until the layout is read, then the order_id
op get_order(id: u128) rollback {
    out = 0;
    if !pre_t8 {
        let v = order_w0[id];
        out = v / 452312848583266388373324160190187140051835877600158453279131187530910662656;
        require out <= 2 else UnknownOrderVersion;
    }
    if out == 0 {
        out = ol_id[id];
        o_maker = ol_maker[id];
        out_key = order_k2[id];
        out_bid = ol_bid[id];
        o_tick = ol_tick[id];
        o_amt = ol_amt[id];
        o_rem = ol_rem[id];
        o_prev = ol_prev[id];
        o_next = ol_next[id];
        o_flip = ol_flip[id];
        o_ftick = ol_ftick[id];
        // packed bools: a nonzero byte is true
        if out_bid > 0 {
            out_bid = 1;
        }
        if o_flip > 0 {
            o_flip = 1;
        }
    } else {
        o_maker = ov_maker[id];
        let meta = ov_meta[id];
        out_bid = meta - (meta / 2) * 2;
        let fl = meta / 2;
        o_flip = fl - (fl / 2) * 2;
        o_tick = ov_tick[id];
        o_ftick = ov_ftick[id];
        o_amt = ov_amt[id];
        o_rem = ov_rem[id];
        o_prev = ov_prev[id];
        o_next = ov_next[id];
        if out == 1 {
            out_key = order_k3[id];
        } else {
            // V2: book_keys[book_index], its length a checked u32 read
            let n = book_keys_len;
            // unreachable: the checked read panics past u32
            require n <= 4294967295 else Unreachable;
            require ov_bidx[id] < n else PairDoesNotExist;
            out_key = book_keys[ov_bidx[id]];
        }
        out = id;
    }
    require o_maker > 0 else OrderDoesNotExist;
    let nx = next_order_id;
    if nx == 0 {
        require out == 0 else OrderDoesNotExist;
    } else {
        require out < nx else OrderDoesNotExist;
    }
}

// get_tick_level(base, tick, is_bid) (see slice 11), key the book key the
// witness host computed; o_prev the head, o_next the tail
op get_tick_level(base: address, tick: u64, is_bid: u64, key: bytes32) rollback {
    if is_bid > 0 {
        lv_first = lvb_head[key][tick];
        o_next = lvb_tail[key][tick];
        if pre_t12 {
            lv_total = lvb_liq[key][tick];
        }
    } else {
        lv_first = lva_head[key][tick];
        o_next = lva_tail[key][tick];
        if pre_t12 {
            lv_total = lva_liq[key][tick];
        }
    }
    o_prev = lv_first;
    if pre_t12 {
        lv_first = 0;
    } else {
        lv_total = 0;
    }
    walk v from lv_first next lv_next {
        // the order read in its book: from T8 its version, then each word
        // of its layout (the legacy 6, V1's 4, V2's 3), word 0 loaded again
        out = 0;
        if !pre_t8 {
            let w = order_w0[v];
            out = w / 452312848583266388373324160190187140051835877600158453279131187530910662656;
            require out <= 2 else UnknownOrderVersion;
        }
        if out == 0 {
            let w0 = ol_id[v];
            let w1 = ol_maker[v];
            out_key = order_k2[v];
            let w3 = ol_amt[v];
            o_rem = ol_rem[v];
            lv_next = ol_next[v];
        } else {
            let m = ov_maker[v];
            o_rem = ov_rem[v];
            lv_next = ov_next[v];
            if out == 1 {
                out_key = order_k3[v];
            }
        }
        require o_rem <= 340282366920938463463374607431768211455 - lv_total else UnderOverflow;
        lv_total = lv_total + o_rem;
    }
}

op withdraw(user: address, token: address, amount: u256)
    modifies balances[user][token]
    ensures balances[user][token] == old(balances[user][token]) - amount
{
    require kept else Unreachable;
    let bal = balances[user][token];
    require bal >= amount else InsufficientBalance;
    // sub_balance reads the balance again
    let cur = balances[user][token];
    balances[user][token] = cur - amount;
}

node checked;
node account np_a_dex;
node slot book_base = 0 field 12 20;
node slot book_quote = 0 word 1 field 12 20;
node slot book_ticks = 0 word 4;
node slot balances = 2 checked 16;
node slot next_order_id = 3 checked 16;
node slot dex_storage_credits = 5 checked 8;
node slot book_keys_len = 4 checked 4;
node slot book_keys = 4 vec;
node ghost out;
node ghost out_base;
node ghost out_quote;
node ghost out_bid;
node ghost out_key;
node revert InvalidTick = 0xce8ef7fc;
node revert TickOutOfBounds = 0xb549f7dd (let tw);
node input kept host np_dex_keep metered;
node fork_before pre_t2 = T2;
node revert Unreachable = 0xdead0001;
node revert InsufficientBalance = 0xf4d678b8;
node abi_group PA_DEX else np_dex_else;
node abi min_tick = 0xa1634b14 returns out word;
node abi max_tick = 0x6882a888 returns out word;
node abi tick_spacing = 0x46ca626b returns out word;
node abi price_scale = 0xc33f59d3 returns out word;
node abi min_order_amount = 0x40bf2aa4 returns out word;
node abi min_price = 0xad9f20a6 returns out word;
node abi max_price = 0x01c11d96 returns out word;
node abi get_next_order_id = 0x2a58b330 returns out word;
node abi balance_of = 0xf7888aec returns out word;
node abi books = 0x0c0dee70 returns out_base out_quote out_bid out;
node abi tick_to_price = 0x269a311d arg tick uint16 returns out;
node abi price_to_tick = 0x87b4e352 arg price uint32 returns out word;
node abi storage_credits_of = 0x4d65338b since T7 returns out word;
node abi book_index_for_key = 0x61285475 since T8 returns out_bid out;
node abi book_key_for_index = 0x3c047a7a arg index uint32 since T8 returns out_key word;
node revert PairDoesNotExist = 0xc5fc4bf4;
node revert IndexAlreadySet = 0x1918c05d;
node revert PairAlreadyExists = 0xc9bb25eb;
node revert VecFull = host np_dex_vec_full;
node input pair_key_at;
node input pair_key_of;
node abi pair_key = 0xcd27ca82 witness key = pair_key_of host np_dex_pk_key returns out_key word;
node input pair_quote;
node fork_before pre_t4 = T4;
node fork_before pre_t8 = T8;
node abi create_pair = 0x9ccb0744 witness key = pair_key_at host np_dex_cp_key mut returns out_key word;
node entry create_pair metered key = pair_key_at;
node emit create_pair host np_dex_cp_push;
node input book_key_at;
node abi set_book_index = 0xaecbd005 arg index uint32 witness key = book_key_at host np_dex_sbi_key mut since T8;
node slot order_w0 = 1 cast;
node slot ol_id = 1 field 16 16;
node slot ol_maker = 1 word 1 field 12 20;
node slot ol_bid = 1 word 3 field 31 1;
node slot ol_tick = 1 word 3 field 29 2;
node slot ol_amt = 1 word 3 field 13 16;
node pad 1 word 3 field 0 13 whole;
node slot ol_rem = 1 word 4 field 16 16;
node slot ol_prev = 1 word 4 field 0 16;
node slot ol_next = 1 word 5 field 16 16;
node slot ol_flip = 1 word 5 field 15 1;
node slot ol_ftick = 1 word 5 field 13 2;
node pad 1 word 5 field 0 13 whole;
node slot ov_maker = 1 field 12 20 cast;
node slot ov_meta = 1 field 11 1 cast;
node slot ov_tick = 1 field 9 2 cast;
node slot ov_ftick = 1 field 7 2 cast;
node slot ov_bidx = 1 field 3 4 cast;
node slot ov_amt = 1 word 1 field 16 16 cast;
node slot ov_rem = 1 word 1 field 0 16 cast;
node slot ov_prev = 1 word 2 field 16 16 cast;
node slot ov_next = 1 word 2 field 0 16 cast;
node slot order_k2 = 1 word 2 cast;
node slot order_k3 = 1 word 3 cast;
node ghost o_maker;
node ghost o_tick;
node ghost o_amt;
node ghost o_rem;
node ghost o_prev;
node ghost o_next;
node ghost o_flip;
node ghost o_ftick;
node revert OrderDoesNotExist = 0x5dcaf2d7;
node revert UnknownOrderVersion = host np_dex_order_version;
node abi get_order = 0x117d4128 arg id uint128 returns out o_maker out_key out_bid o_tick int16 o_amt o_rem o_prev o_next o_flip o_ftick int16;
node abi withdraw = 0x08fab167 caller user mut arg amount uint128;
node emit withdraw host np_dex_wd_send;
node slot lvb_head = 0 inner 2 field 16 16;
node slot lvb_tail = 0 inner 2 field 0 16;
node slot lvb_liq = 0 inner 2 word 1 field 16 16;
node slot lvb_lhi = 0 inner 2 word 1 field 0 16 cast;
node slot lva_head = 0 inner 3 field 16 16;
node slot lva_tail = 0 inner 3 field 0 16;
node slot lva_liq = 0 inner 3 word 1 field 16 16;
node slot lva_lhi = 0 inner 3 word 1 field 0 16 cast;
node ghost lv_first;
node ghost lv_next;
node ghost lv_total;
node input level_key_at;
node fork_before pre_t12 = T12;
node revert UnderOverflow = panic 0x11;
node abi get_tick_level = 0x949bc662 arg tick uint16 arg is_bid uint8 witness key = level_key_at host np_dex_lvl_key returns o_prev o_next lv_total;
