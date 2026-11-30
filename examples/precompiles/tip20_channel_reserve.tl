// TIP-1034 TIP-20 channel reserve as a tl-ledger program: the state-changing
// surface of Tempo's reference node, crates/precompiles/src/
// tip20_channel_reserve/{mod,dispatch}.rs in tempoxyz/tempo at 18679029
// (latest fork: T12+ paths, T7+ storage credits, T14 retired-root checks).
//
// Ops -> reference (mod.rs):
//   open           TIP20ChannelReserve::open (+ write_channel_state_spending_credit)
//   settle         TIP20ChannelReserve::settle
//   top_up         TIP20ChannelReserve::top_up
//   request_close  TIP20ChannelReserve::request_close
//   close          TIP20ChannelReserve::close (+ delete_channel_state_and_credit_payer,
//                  credit_channel_storage_slots)
//   withdraw       TIP20ChannelReserve::withdraw (same internal helpers)
//   mint           environment, not the reserve: the channel token's TIP-20
//                  mint (tip20.tl's checks), so payers can hold funds.
//
// Conventions (as tip20.tl): sender is msg.sender; each op checks in the
// reference's order with its error variant names (TIP20ChannelReserveError,
// and TIP20Error for the token's own checks); events are not state.
//
// Model of the reserve's storage:
//   - one channel token per ledger (as tip20.tl is one token): balance[a] is
//     the token's TIP-20 balance of every holder but the reserve, whose own
//     balance is reserve_balance; held is their sum;
//   - a channel is keyed by its id, a parameter: the reference computes it as
//     keccak256 of the descriptor (payer, payee, operator, token, salt,
//     authorizedSigner, expiringNonceHash, reserve address, chain id); it is a
//     derivation, not a check, so ops take the descriptor fields they read
//     plus the id. salt, token and the nonce hash enter only through the id;
//   - PackedChannelState{settled, deposit, close_requested_at,
//     uses_logical_receive_policy_sender} is kept as settled[c],
//     escrow[c] = deposit - settled and headroom[c] = U96_MAX - deposit (a
//     bijection while settled <= deposit <= U96_MAX, which the reference
//     maintains), plus close_requested_at[c] and uses_logical_sender[c];
//     exists() (deposit != 0) is ch_open[c]. This makes the per-channel
//     facts settled <= deposit <= U96_MAX hold by construction, which no
//     linear invariant over scalars can state;
//   - escrow conservation: sum(escrow) == reserve_balance, i.e. the reserve's
//     token balance is exactly the unsettled deposits of open channels;
//   - opened_this_tx is transient in the reference (cleared per transaction);
//     here it persists, which is equivalent: a later transaction derives a
//     different expiringNonceHash and so a different channel id;
//   - channel_storage_credits: open spends one credit when it has one (the
//     packed slot costs exactly one, else the reference fails Fatal); a
//     delete credits the payer one slot, saturating at u64 (TIP-1060
//     track_minted_credits is taken to mint one credit per deleted slot).
//
// Externs: verdicts the reserve cannot compute (TIP-403 policy and TIP-1028
// receive-policy verdicts on resolved addresses, Recipient::validate, the
// address registry's virtual-address test, AccountKeychain.is_retired_root,
// voucher ECDSA recovery, the block timestamp, the transaction's seeded
// open-context hash). Addresses are taken as already resolved
// (Recipient::resolve: a virtual address's balance is its master's).
// uint96 ABI fields (deposit, cumulativeAmount, additionalDeposit,
// captureAmount) are checked first, as the ABI decoder does (AbiDecodeError,
// no variant).
//
// Left out: pre-T12 paths (ensure_authorized_as + system_transfer_from
// order), AccountKeychain spending limits on channel_reserve_transfer (as in
// tip20.tl), the TIP20Token::from_address validity of descriptor.token (one
// token here), and the exact TIP-1060 credit counts (see above).
// close takes the voucher's (cumulativeAmount, signature) only through two
// verdicts (capture <= cumulative, and signature over cumulative is valid):
// v0 allows at most 6 parameters and close's descriptor already needs 5.

ledger tip20_channel_reserve;

// TIP20_CHANNEL_RESERVE_ADDRESS.
const RESERVE: address = 0x4d50500000000000000000000000000000000000;
const U96_MAX: u256 = 79228162514264337593543950335;
const U64_MAX: u256 = 18446744073709551615;
const U32_MAX: u256 = 4294967295;
const CLOSE_GRACE_PERIOD: u256 = 900;
// The channel token (descriptor.token), for its pause flag.
const TOKEN: address = 0x20c0000000000000000000000000000000000001;

// The channel token (TIP-20 state the reserve moves through
// channel_reserve_transfer).
state balance: map[address] u256;
state held: u256;
state reserve_balance: u256;

// Channel state (PackedChannelState, re-encoded, see above).
state ch_open: map[bytes32] bool;
state settled: map[bytes32] u256;
state escrow: map[bytes32] u256;
state headroom: map[bytes32] u256;
state close_requested_at: map[bytes32] u256;
state opened_this_tx: map[bytes32] bool;
state storage_credits: map[address] u256;

// The token's pause flag and policy verdicts: may_receive is the TIP-403
// recipient role (mint); transfer_forbidden[from][to] is
// !ensure_transfer_authorized(from, to) (sender role of from, then recipient
// role of to).
extern paused: map[address] bool;
extern may_receive: map[address] bool;
extern transfer_forbidden: map[address][address] bool;
// TIP-1028 validate_receive_policy(token, sender, receiver) rejects.
extern receive_blocked: map[address][address] bool;
// Recipient::validate: zero or TIP-20-prefixed target.
extern invalid_recipient: map[address] bool;
// The target is RECEIVE_POLICY_GUARD_ADDRESS.
extern reserved_recipient: map[address] bool;
// open's payee test on (payee, operator): payee is zero or TIP-20-prefixed,
// or virtual with a zero or virtual operator.
extern invalid_payee: map[address][address] bool;
// The address is zero (operator.is_zero()).
extern is_zero: map[address] bool;
// AccountKeychain.is_retired_root (T14+) of expected_signer(payer,
// authorizedSigner): the authorized signer, or the payer when it is zero.
extern signer_retired: map[address][address] bool;
// The handler did not seed channel_open_context_hash for the transaction of
// this sender (it reads zero).
extern open_context_unset: map[address] bool;
// This call's voucher for the channel: SignatureVerifier.recover over the
// voucher digest of (channel, cumulative) yields expected_signer(descriptor).
extern voucher_ok: map[bytes32] bool;
// close: this call's captureAmount > cumulativeAmount.
extern capture_above_voucher: map[bytes32] bool;
// Block timestamp saturated to u64 (now); request_close saturates it to u32.
extern now: u256;

// The token's supply (held + reserve_balance) stays under TIP-20's u128 cap.
invariant cap_bound: held + reserve_balance <= max_u128;
invariant holders: sum(balance) == held;
invariant reserved: sum(escrow) == reserve_balance;

// Token balances move only while the token is unpaused.
guard unpaused: !paused[TOKEN] before balance, reserve_balance;
// Only open, under a seeded transaction context, marks ids used.
guard seeded: !open_context_unset[sender] before opened_this_tx;

// channel_storage_credits is a Mapping<Address, u64> credited with
// saturating_add; close_requested_at is a packed u32 (now_u32 saturates).
invariant credits_fit[a: address]: storage_credits[a] <= U64_MAX;
invariant close_at_fit[c: bytes32]: close_requested_at[c] <= U32_MAX;

// --- environment: the token's issuer mints (tip20.tl mint) -------------------

op mint(to: address, amount: u256)
    modifies balance[to], held
    ensures balance[to] == old(balance[to]) + amount && held == old(held) + amount
    // Liveness (tip20 mint, validate_mint, _mint): an unpaused token, a
    // valid recipient its policy lets receive, not the guard, and a new
    // total supply (held + reserve_balance) within the cap, inclusive
    // (new_supply > supply_cap fails; the amount is bounded to u128 so the
    // sum is the reference's checked_add).
    completes when !paused[TOKEN] && !invalid_recipient[to] && may_receive[to] && !reserved_recipient[to] && amount <= max_u128 && held + reserve_balance + amount <= max_u128
    reverts when paused[TOKEN]
    reverts when invalid_recipient[to]
    reverts when !may_receive[to]
    reverts when reserved_recipient[to]
    reverts when amount > max_u128
    reverts when amount <= max_u128 && held + reserve_balance + amount > max_u128
{
    require !paused[TOKEN] else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_receive[to] else PolicyForbids;
    // validate_inbound_or_block: the guard takes no direct deliveries.
    require !reserved_recipient[to] else AddressReserved;
    require amount <= max_u128 - reserve_balance - held else SupplyCapExceeded;
    held += amount;
    balance[to] += amount;
}

// --- open --------------------------------------------------------------------

// open: a fresh id (no live state, not opened this tx), a valid payee, a
// nonzero deposit, an active signer, a seeded context hash, the payer's
// transfer and the payee's receive policy authorized; the deposit moves
// from the payer to the reserve, the channel opens with deposit and zero
// settled, and one payer-attributed storage credit is spent when held
// (write_channel_state_spending_credit).
op open(sender: address, payee: address, operator: address, signer: address, channel: bytes32, deposit: u256)
    modifies balance[sender], held, reserve_balance, ch_open[channel], escrow[channel], headroom[channel], storage_credits[sender], opened_this_tx[channel]
    ensures deposit >= 1 && deposit <= U96_MAX
    ensures ch_open[channel] && opened_this_tx[channel]
    ensures escrow[channel] == old(escrow[channel]) + deposit && headroom[channel] + deposit == U96_MAX
    ensures balance[sender] + deposit == old(balance[sender]) && held + deposit == old(held)
    ensures reserve_balance == old(reserve_balance) + deposit
    ensures storage_credits[sender] + 1 == old(storage_credits[sender]) when storage_credits[sender] >= 1
    ensures storage_credits[sender] == 0 when storage_credits[sender] == 0
{
    require deposit <= U96_MAX else AbiDecodeError;
    require !invalid_payee[payee][operator] else InvalidPayee;
    require deposit > 0 else ZeroDeposit;
    require !signer_retired[sender][signer] else RootKeyRetired;
    require !open_context_unset[sender] else ExpiringNonceHashNotSet;
    require !ch_open[channel] && !opened_this_tx[channel] else ChannelAlreadyExists;
    // T12: ensure_transfer_authorized(payer, payee), then TIP-1028 for payee.
    require !transfer_forbidden[sender][payee] else PolicyForbids;
    require !receive_blocked[sender][payee] else PolicyForbids;
    // channel_reserve_transfer(payer -> reserve, deposit, payer).
    require !paused[TOKEN] else ContractPaused;
    require !receive_blocked[sender][RESERVE] else PolicyForbids;
    require deposit <= balance[sender] else InsufficientBalance;
    balance[sender] -= deposit;
    held -= deposit;
    reserve_balance += deposit;
    // write_channel_state_spending_credit.
    // A closed or never-opened slot reads zero (every delete zeroes it), so
    // settled and close_requested_at need no write.
    ch_open[channel] = true;
    escrow[channel] += deposit;
    headroom[channel] = U96_MAX - deposit;
    if storage_credits[sender] > 0 {
        storage_credits[sender] -= 1;
    }
    opened_this_tx[channel] = true;
}

// --- settle ------------------------------------------------------------------

// settle: a live channel, the payee or a nonzero operator calling, a
// strictly increasing cumulative within the deposit, a valid voucher, and
// the delivery authorized; settled becomes cumulative and only the delta
// moves from the reserve to the payee. Deposit, headroom and the close
// timer are untouched (settlement neither cancels nor extends a close).
op settle(sender: address, payer: address, payee: address, operator: address, channel: bytes32, cumulative: u256)
    modifies reserve_balance, held, balance[payee], escrow[channel], settled[channel]
    ensures ch_open[channel] && voucher_ok[channel]
    ensures sender == operator && !is_zero[operator] when sender != payee
    ensures old(settled[channel]) + 1 <= cumulative && cumulative <= old(settled[channel]) + old(escrow[channel])
    ensures settled[channel] == cumulative
    ensures escrow[channel] + cumulative == old(escrow[channel]) + old(settled[channel])
    ensures balance[payee] + old(settled[channel]) == old(balance[payee]) + cumulative
    ensures reserve_balance + cumulative == old(reserve_balance) + old(settled[channel])
    ensures held + old(settled[channel]) == old(held) + cumulative
{
    require cumulative <= U96_MAX else AbiDecodeError;
    require ch_open[channel] else ChannelNotFound;
    if sender == payee {
    } else {
        require !is_zero[operator] && sender == operator else NotPayeeOrOperator;
    }
    // cumulative > deposit, then cumulative <= settled.
    if cumulative > settled[channel] {
        require cumulative - settled[channel] <= escrow[channel] else AmountExceedsDeposit;
    } else {
        require cumulative > settled[channel] else AmountNotIncreasing;
    }
    require voucher_ok[channel] else InvalidSignature;
    let delta = cumulative - settled[channel];
    require !transfer_forbidden[payer][payee] else PolicyForbids;
    // channel_reserve_transfer(reserve -> payee, delta, receive_policy_sender).
    require !paused[TOKEN] else ContractPaused;
    require !reserved_recipient[payee] else AddressReserved;
        require !receive_blocked[payer][payee] else PolicyForbids;
    reserve_balance -= delta;
    held += delta;
    balance[payee] += delta;
    escrow[channel] -= delta;
    settled[channel] += delta;
}

// --- top_up ------------------------------------------------------------------

// top_up: only the payer, on a live channel; adds the deposit (checked
// against the u96 range) after the same funding checks as open, and always
// leaves the close timer cancelled (a zero top-up only cancels it).
op top_up(sender: address, payer: address, payee: address, signer: address, channel: bytes32, additional: u256)
    modifies balance[sender], held, reserve_balance, escrow[channel], headroom[channel], close_requested_at[channel]
    ensures ch_open[channel] && sender == payer && additional <= U96_MAX
    ensures close_requested_at[channel] == 0
    ensures !signer_retired[payer][signer] && additional <= old(headroom[channel]) when additional >= 1
    ensures escrow[channel] == old(escrow[channel]) + additional && headroom[channel] + additional == old(headroom[channel])
    ensures balance[sender] + additional == old(balance[sender]) && held + additional == old(held)
    ensures reserve_balance == old(reserve_balance) + additional
    // Liveness (mod.rs top_up): an existing channel and the payer calling;
    // a zero top-up then completes (a no-op, or clearing a close request).
    // A nonzero one also needs an active signer, deposit + additional within
    // u96 (checked_add; additional <= headroom, inclusive), the payer's
    // transfer to the payee and the payee's receive policy authorized, an
    // unpaused token, the reserve accepting it, and the payer's balance
    // (channel_reserve_transfer: amount <= balance, inclusive).
    completes when additional == 0 && ch_open[channel] && sender == payer
    completes when additional >= 1 && additional <= U96_MAX && ch_open[channel] && sender == payer && !signer_retired[payer][signer] && additional <= headroom[channel] && !transfer_forbidden[sender][payee] && !receive_blocked[sender][payee] && !paused[TOKEN] && !receive_blocked[sender][RESERVE] && additional <= balance[sender]
{
    require additional <= U96_MAX else AbiDecodeError;
    require ch_open[channel] else ChannelNotFound;
    require sender == payer else NotPayer;
    // A zero top-up without a close request returns at once.
    if additional == 0 && close_requested_at[channel] == 0 {
    } else {
        if additional > 0 {
            require !signer_retired[payer][signer] else RootKeyRetired;
            require additional <= headroom[channel] else DepositOverflow;
            require !transfer_forbidden[sender][payee] else PolicyForbids;
                require !receive_blocked[sender][payee] else PolicyForbids;
            require !paused[TOKEN] else ContractPaused;
            require !receive_blocked[sender][RESERVE] else PolicyForbids;
            require additional <= balance[sender] else InsufficientBalance;
            balance[sender] -= additional;
            held -= additional;
            reserve_balance += additional;
            escrow[channel] += additional;
            headroom[channel] -= additional;
        }
        close_requested_at[channel] = 0;
    }
}

// --- request_close -----------------------------------------------------------

// request_close: only the payer, on a live channel; starts the timer at
// now_u32() (saturating) and keeps an active request's original deadline.
op request_close(sender: address, payer: address, channel: bytes32)
    modifies close_requested_at[channel]
    ensures ch_open[channel] && sender == payer
    ensures close_requested_at[channel] == old(close_requested_at[channel]) when close_requested_at[channel] >= 1
    ensures close_requested_at[channel] == now when close_requested_at[channel] == 0 && now <= U32_MAX
    ensures close_requested_at[channel] == U32_MAX when close_requested_at[channel] == 0 && now >= U32_MAX + 1
    // Liveness (mod.rs request_close): an existing channel and the payer
    // calling; a repeat request is a no-op, not a revert. Its reverts are
    // the first ensures.
    completes when ch_open[channel] && sender == payer
{
    require ch_open[channel] else ChannelNotFound;
    require sender == payer else NotPayer;
    if close_requested_at[channel] == 0 {
        if now <= U32_MAX {
            close_requested_at[channel] = now;
        } else {
            close_requested_at[channel] = U32_MAX;
        }
    }
}

// --- close -------------------------------------------------------------------

// close: the payee or a nonzero operator; capture in [settled, deposit]
// and within the voucher; a new voucher only when capturing more than
// settled; the payee gets capture - settled, the payer the rest of the
// deposit, the packed state is deleted and the payer credited one slot
// (credit_channel_storage_slots, saturating).
op close(sender: address, payer: address, payee: address, operator: address, channel: bytes32, capture: u256)
    modifies reserve_balance, held, balance[payee], balance[payer], escrow[channel], ch_open[channel], settled[channel], headroom[channel], close_requested_at[channel], storage_credits[payer]
    ensures sender == operator && !is_zero[operator] when sender != payee
    ensures old(settled[channel]) <= capture && capture <= old(settled[channel]) + old(escrow[channel])
    ensures !ch_open[channel] && escrow[channel] == 0 && settled[channel] == 0 && headroom[channel] == 0 && close_requested_at[channel] == 0
    ensures reserve_balance + old(escrow[channel]) == old(reserve_balance) && held == old(held) + old(escrow[channel])
    ensures balance[payee] + old(settled[channel]) == old(balance[payee]) + capture when payee != payer
    // The payer's refund (deposit - capture) follows from this, the
    // modifies list and holders (sum(balance) == held).
    ensures balance[payer] == old(balance[payer]) + old(escrow[channel]) when payee == payer
    ensures storage_credits[payer] == old(storage_credits[payer]) + 1 when storage_credits[payer] < U64_MAX
    ensures storage_credits[payer] == U64_MAX when storage_credits[payer] == U64_MAX
    // Liveness (mod.rs close): capturing nothing new (capture == settled, so
    // delta is 0: no voucher check, and capture <= deposit) closes an
    // existing channel for the payee or its operator whenever the refund
    // (the remaining escrow) can move to the payer. Captures above settled
    // also need the voucher (signature over cumulative), the payer's
    // transfer to the payee, an unpaused token, a non-reserved payee and its
    // receive policy, and capture <= deposit (settled + escrow, inclusive).
    completes when sender == payee && capture <= U96_MAX && ch_open[channel] && capture == settled[channel] && !capture_above_voucher[channel] && !paused[TOKEN] && !receive_blocked[RESERVE][payer]
    completes when sender != payee && sender == operator && !is_zero[operator] && capture <= U96_MAX && ch_open[channel] && capture == settled[channel] && !capture_above_voucher[channel] && !paused[TOKEN] && !receive_blocked[RESERVE][payer]
    completes when sender == payee && capture <= U96_MAX && ch_open[channel] && capture > settled[channel] && capture - settled[channel] <= escrow[channel] && !capture_above_voucher[channel] && voucher_ok[channel] && !transfer_forbidden[payer][payee] && !paused[TOKEN] && !reserved_recipient[payee] && !receive_blocked[payer][payee] && !receive_blocked[RESERVE][payer]
    completes when sender != payee && sender == operator && !is_zero[operator] && capture <= U96_MAX && ch_open[channel] && capture > settled[channel] && capture - settled[channel] <= escrow[channel] && !capture_above_voucher[channel] && voucher_ok[channel] && !transfer_forbidden[payer][payee] && !paused[TOKEN] && !reserved_recipient[payee] && !receive_blocked[payer][payee] && !receive_blocked[RESERVE][payer]
    // captureAmount is a uint96 (AbiDecodeError); load_existing_state
    // (ChannelNotFound); capture > cumulative (CaptureAmountInvalid). The
    // operator and capture-range reverts are the ensures above.
    reverts when capture > U96_MAX
    reverts when !ch_open[channel]
    reverts when capture_above_voucher[channel]
{
    require capture <= U96_MAX else AbiDecodeError;
    require ch_open[channel] else ChannelNotFound;
    if sender == payee {
    } else {
        require !is_zero[operator] && sender == operator else NotPayeeOrOperator;
    }
    require capture >= settled[channel] && !capture_above_voucher[channel] else CaptureAmountInvalid;
    require capture - settled[channel] <= escrow[channel] else AmountExceedsDeposit;
    let delta = capture - settled[channel];
    let refund = escrow[channel] - delta;
    // Checks of both deliveries come before either write; the second pause
    // check (refund leg after a capture) re-reads the same flag and is
    // folded into the first.
    if delta > 0 {
        require voucher_ok[channel] else InvalidSignature;
        require !transfer_forbidden[payer][payee] else PolicyForbids;
        require !paused[TOKEN] else ContractPaused;
        require !reserved_recipient[payee] else AddressReserved;
        require !receive_blocked[payer][payee] else PolicyForbids;
        if refund > 0 {
            require !receive_blocked[RESERVE][payer] else PolicyForbids;
            reserve_balance -= escrow[channel];
            held += escrow[channel];
            balance[payee] += delta;
            balance[payer] += refund;
        } else {
            reserve_balance -= delta;
            held += delta;
            balance[payee] += delta;
        }
    } else {
        if refund > 0 {
            require !paused[TOKEN] else ContractPaused;
            require !receive_blocked[RESERVE][payer] else PolicyForbids;
            reserve_balance -= refund;
            held += refund;
            balance[payer] += refund;
        }
    }
    escrow[channel] = 0;
    // delete_channel_state_and_credit_payer.
    ch_open[channel] = false;
    settled[channel] = 0;
    headroom[channel] = 0;
    close_requested_at[channel] = 0;
    if storage_credits[payer] < U64_MAX {
        storage_credits[payer] += 1;
    }
}

// --- withdraw ----------------------------------------------------------------

// withdraw: only the payer, once the close grace period has elapsed;
// refunds the unsettled deposit, deletes the state and credits the payer.
op withdraw(sender: address, payer: address, channel: bytes32)
    modifies reserve_balance, held, balance[payer], escrow[channel], ch_open[channel], settled[channel], headroom[channel], close_requested_at[channel], storage_credits[payer]
    ensures sender == payer && old(close_requested_at[channel]) >= 1 && now >= old(close_requested_at[channel]) + CLOSE_GRACE_PERIOD
    ensures !ch_open[channel] && escrow[channel] == 0 && settled[channel] == 0 && headroom[channel] == 0 && close_requested_at[channel] == 0
    ensures balance[payer] == old(balance[payer]) + old(escrow[channel]) && held == old(held) + old(escrow[channel])
    ensures reserve_balance + old(escrow[channel]) == old(reserve_balance)
    ensures storage_credits[payer] == old(storage_credits[payer]) + 1 when storage_credits[payer] < U64_MAX
    ensures storage_credits[payer] == U64_MAX when storage_credits[payer] == U64_MAX
    // Liveness (mod.rs withdraw): an existing channel, the payer calling, a
    // close requested (nonzero stamp) and now >= requested_at +
    // CLOSE_GRACE_PERIOD (inclusive), and the refund (deposit - settled, the
    // escrow) movable to the payer when nonzero (the stamp is a u32). The
    // stamp and grace reverts are the first ensures.
    completes when ch_open[channel] && sender == payer && close_requested_at[channel] >= 1 && close_requested_at[channel] <= U32_MAX && now >= close_requested_at[channel] + CLOSE_GRACE_PERIOD && escrow[channel] == 0
    completes when ch_open[channel] && sender == payer && close_requested_at[channel] >= 1 && close_requested_at[channel] <= U32_MAX && now >= close_requested_at[channel] + CLOSE_GRACE_PERIOD && !paused[TOKEN] && !receive_blocked[RESERVE][payer]
    reverts when !ch_open[channel]
    reverts when escrow[channel] >= 1 && paused[TOKEN]
    reverts when escrow[channel] >= 1 && receive_blocked[RESERVE][payer]
{
    require ch_open[channel] else ChannelNotFound;
    require sender == payer else NotPayer;
    // close_requested_at != 0 && now >= close_requested_at + CLOSE_GRACE_PERIOD.
    require close_requested_at[channel] > 0 && now >= CLOSE_GRACE_PERIOD else CloseNotReady;
    require now - CLOSE_GRACE_PERIOD >= close_requested_at[channel] else CloseNotReady;
    let refund = escrow[channel];
    if refund > 0 {
        require !paused[TOKEN] else ContractPaused;
        require !receive_blocked[RESERVE][payer] else PolicyForbids;
        reserve_balance -= refund;
        held += refund;
        balance[payer] += refund;
        escrow[channel] -= refund;
    }
    ch_open[channel] = false;
    settled[channel] = 0;
    headroom[channel] = 0;
    close_requested_at[channel] = 0;
    if storage_credits[payer] < U64_MAX {
        storage_credits[payer] += 1;
    }
}
