// lang2 (d, e): examples/fees.tl with u128 reserves and per-token conservation.
// Tempo's fee manager and fee AMM as a tl-ledger program: the state-changing
// surface of crates/precompiles/src/tip_fee_manager/{mod,amm,dispatch}.rs in
// tempoxyz/tempo at 123d4f71 (latest fork: T12+, so the T1C reservation, the
// T3 user-token no-op, T5 two-hop routing and T8 policy checks all apply).
//
// Eight entry points: the six ABI mutators (setValidatorToken, setUserToken,
// distributeFees, mint, burn, rebalanceSwap) and the two protocol hooks the
// transaction handler calls around every transaction (collect_fee_pre_tx,
// collect_fee_post_tx, the second with execute_fee_swap inlined).
//
// Conventions (as in tip20.tl):
//   - a parameter named sender is msg.sender; each op lists its checks in the
//     reference's order so the first failing check names the reference's
//     error; all checks come before the first write (the reference writes
//     some state before later checks and relies on the frame's revert);
//   - events are not state;
//   - TIP-20 balances the fee manager moves are in this ledger:
//     balance[token][holder] for every holder but the fee manager, whose
//     holdings are fm_balance[token]. The TIP-20 side's own verdicts (pause,
//     TIP-403 policy, Recipient::validate, the reserved receive-policy guard,
//     AccountKeychain spending limits) are extern. tip20.tl proves those
//     checks; here they gate the fee manager's moves in the reference order
//     of TIP20Token::{transfer, system_transfer_from, transfer_fee_pre_tx,
//     transfer_fee_post_tx}. A holder is never the fee manager itself (a
//     transfer from the fee manager to itself moves nothing in the
//     reference, and the drivers keep it out of holder arguments).
//   - pools: Pool reserves, keyed by the directional pair, as
//     reserve_user[user_token][validator_token] and reserve_validator[..][..]
//     (u128 in the reference; every write here is proved <= max_u128 by the
//     reference's own checked-add checks). LP state is keyed by the pool id
//     (keccak256 of the pair, computed by the caller), as the reference keys
//     it: lp_supply[pool] and lp_balance[pool][holder].
//   - transient storage (pending_fee_swap_reservation, two_hop_intermediate)
//     is state that the driver clears between transactions; the intermediate
//     is keyed by the user token (the one pre_tx and post_tx share in a
//     transaction), with a bool saying whether pre_tx routed through it.
//   - get_validator_token(beneficiary) (the stored token, or pathUSD when
//     unset) is resolved by the caller: the hooks take validator_token.
//
// Price math. Every quantity the reference computes with a product or a
// quotient is an extern the driver supplies for this call, and every
// invariant here is proved for any value of it:
//   price_out        = floor(amount_in * 9970 / 10000)  (compute_amount_out)
//   price_out2       = floor(price_out * 9970 / 10000)  (two-hop second leg)
//   rebalance_in     = floor(amount_out * 9985 / 10000) + 1
//   lp_minted        = floor(amount / 2) - 1000 on a pool's first deposit,
//                      else floor(amount * lp_supply / (V + floor(9985 * U / 10000)))
//   lp_burn_user     = floor(liquidity * U / lp_supply)
//   lp_burn_validator= floor(liquidity * V / lp_supply)
//   lp_calc_fails    = the mint or burn quotient's checked_mul/checked_div fails
// Multiplication overflow of a constant rate is linear and checked here
// (MAX_FEE_IN, MAX_REBALANCE_OUT). What no linear invariant over the touched
// entries can state, and is therefore not proved: that pricing favours the
// pool (floors round against the swapper), and LP-share value (a pool's
// reserves per LP token never fall on mint or burn), which are statements
// about products of state.
//
// Invariants proved for every op, alias case and path:
//   - moves: every op only moves TIP-20 balances; none mints or burns (the
//     sum of every holder's balance, the fee manager's included, is the
//     ghost token_supply, which no op writes);
//   - solvent: the fee manager's obligations (pool reserves, collected
//     fees, fees escrowed between pre_tx and post_tx) never exceed its
//     holdings, summed over tokens;
//   - lp: LP tokens held never exceed LP supply (MIN_LIQUIDITY is locked in
//     supply with no holder).
// fee_escrow is ghost state (no reference slot): pre_tx escrows the fee it
// takes, and post_tx requires the handler's contract that the refund plus
// the actual spending stay within it (FeeAccounting is never the reference's
// error: the handler always passes refund + actual == max_amount).

ledger fees;

const FEE_MANAGER: address = 0xfeec000000000000000000000000000000000000;
// floor(max_u256 / 9970) and floor(max_u256 / 9985): above them amount * M
// (or * N) overflows, UnderOverflow in the reference.
const MAX_FEE_IN: u256 = 11614051076962507063547741726046931580067200066764349452302666399991286824;
const MAX_REBALANCE_OUT: u256 = 11596603829475833292295541813589174547147720046634007415068360942204619893;

state validator_tokens: map[address] address;
state user_tokens: map[address] address;
state collected_fees: map[address][address] u256;
state reserve_user: map[address][address] u128;
state reserve_validator: map[address][address] u128;
state lp_supply: map[bytes32] u256;
state lp_balance: map[bytes32][address] u256;
// Transient (T1C+, T5+).
state reservation: map[address][address] u256;
state two_hop: map[address] bool;
state hop: map[address] address;
// TIP-20 balances the fee manager moves.
state balance: map[address][address] u256;
state fm_balance: map[address] u256;
// Ghosts.
state fee_escrow: map[address][address] u256;
state token_supply: u256;
// Ghost: each token's supply in this ledger (no op writes it).
state token_supply_of: map[address] u256;

// TIP20Factory.is_tip20 (and the TIP-20 prefix check of from_address).
extern is_tip20: map[address] bool;
// The token's currency is "USD".
extern usd: map[address] bool;
// TIP-20 verdicts, per token, as they stand when the op runs.
extern token_paused: map[address] bool;
extern may_send: map[address][address] bool;     // [token][account] AuthRole::sender
extern may_receive: map[address][address] bool;  // [token][account] AuthRole::recipient
extern invalid_recipient: map[address] bool;
extern reserved_recipient: map[address] bool;
// AccountKeychain.authorize_transfer(fee_payer, token, max_amount) fails.
extern spending_limit_exceeded: map[address][address] bool;
// The user token's quote token (two-hop intermediate), and whether it is
// unusable for this pair (zero, or the validator token itself).
extern quote_token: map[address] address;
extern no_hop: map[address][address] bool;
// Price math (see the header).
extern price_out: u256;
extern price_out2: u256;
extern rebalance_in: u256;
extern lp_minted: u256;
extern lp_burn_user: u256;
extern lp_burn_validator: u256;
extern lp_calc_fails: bool;

invariant moves: sum(balance) + sum(fm_balance) == token_supply;
invariant solvent: sum(reserve_user) + sum(reserve_validator) + sum(collected_fees) + sum(fee_escrow) == sum(fm_balance);
invariant lp: sum(lp_balance) <= sum(lp_supply);
// Per-token conservation: crediting one token's fee-manager balance for
// another token's transfer keeps the totals above but breaks this.
invariant moves_t[t: address]: sum(balance[t]) + fm_balance[t] == token_supply_of[t];

// --- IFeeManager ---------------------------------------------------------------

op set_validator_token(sender: address, token: address, beneficiary: address) {
    require is_tip20[token] else InvalidToken;
    require sender != beneficiary else CannotChangeWithinBlock;
    require usd[token] else InvalidCurrency;
    validator_tokens[sender] = token;
}

// From T3 an unchanged token skips the write and the event; the state is the
// same either way.
op set_user_token(sender: address, token: address) {
    require is_tip20[token] else InvalidToken;
    require usd[token] else InvalidCurrency;
    user_tokens[sender] = token;
}

// Anyone may call it; it pays the validator's whole balance, or does nothing.
op distribute_fees(validator: address, token: address) {
    if collected_fees[validator][token] > 0 {
        require is_tip20[token] else InvalidToken;
        require !token_paused[token] else ContractPaused;
        require !invalid_recipient[validator] else InvalidRecipient;
        require may_send[token][FEE_MANAGER] && may_receive[token][validator] else PolicyForbids;
        require !reserved_recipient[validator] else AddressReserved;
        require collected_fees[validator][token] <= fm_balance[token] else InsufficientBalance;
        let amount = collected_fees[validator][token];
        collected_fees[validator][token] = 0;
        fm_balance[token] -= amount;
        balance[token][validator] += amount;
    }
}

// --- ITIPFeeAMM ----------------------------------------------------------------

op mint(sender: address, user_token: address, validator_token: address, pool: bytes32, amount: u256, to: address) {
    require user_token != validator_token else IdenticalAddresses;
    require amount > 0 else InvalidAmount;
    require is_tip20[user_token] else InvalidToken;
    require usd[user_token] else InvalidCurrency;
    require is_tip20[validator_token] else InvalidToken;
    require usd[validator_token] else InvalidCurrency;
    require may_send[user_token][sender] && may_receive[user_token][FEE_MANAGER] && may_receive[user_token][to] else PolicyForbids;
    require may_receive[validator_token][to] else PolicyForbids;
    if reserve_user[user_token][validator_token] == 0 && reserve_validator[user_token][validator_token] == 0 {
        // First deposit: amount / 2 must exceed MIN_LIQUIDITY, which is locked.
        require amount > 2001 else InsufficientLiquidity;
        require lp_supply[pool] <= max_u256 - 1000 else UnderOverflow;
        require lp_minted > 0 else InsufficientLiquidity;
        require !token_paused[validator_token] else ContractPaused;
        require may_send[validator_token][sender] && may_receive[validator_token][FEE_MANAGER] else PolicyForbids;
        require amount <= balance[validator_token][sender] else InsufficientBalance;
        require amount <= max_u128 else InvalidAmount;
        require reserve_validator[user_token][validator_token] <= max_u128 - amount else InvalidAmount;
        require lp_minted <= max_u256 - 1000 - lp_supply[pool] else UnderOverflow;
        require lp_minted <= max_u256 - lp_balance[pool][to] else UnderOverflow;
        balance[validator_token][sender] -= amount;
        fm_balance[validator_token] += amount;
        reserve_validator[user_token][validator_token] += amount;
        lp_supply[pool] += 1000;
        lp_supply[pool] += lp_minted;
        lp_balance[pool][to] += lp_minted;
    } else {
        // V + floor(9985 * U / 10000) is zero only when V == 0 and U <= 1.
        if reserve_validator[user_token][validator_token] == 0 {
            require reserve_user[user_token][validator_token] >= 2 else DivisionByZero;
        }
        require !lp_calc_fails else InvalidSwapCalculation;
        require lp_minted > 0 else InsufficientLiquidity;
        require !token_paused[validator_token] else ContractPaused;
        require may_send[validator_token][sender] && may_receive[validator_token][FEE_MANAGER] else PolicyForbids;
        require amount <= balance[validator_token][sender] else InsufficientBalance;
        require amount <= max_u128 else InvalidAmount;
        require reserve_validator[user_token][validator_token] <= max_u128 - amount else InvalidAmount;
        require lp_minted <= max_u256 - lp_supply[pool] else UnderOverflow;
        require lp_minted <= max_u256 - lp_balance[pool][to] else UnderOverflow;
        balance[validator_token][sender] -= amount;
        fm_balance[validator_token] += amount;
        reserve_validator[user_token][validator_token] += amount;
        lp_supply[pool] += lp_minted;
        lp_balance[pool][to] += lp_minted;
    }
}

op burn(sender: address, user_token: address, validator_token: address, pool: bytes32, liquidity: u256, to: address) {
    require user_token != validator_token else IdenticalAddresses;
    require liquidity > 0 else InvalidAmount;
    require is_tip20[user_token] else InvalidToken;
    require usd[user_token] else InvalidCurrency;
    require is_tip20[validator_token] else InvalidToken;
    require usd[validator_token] else InvalidCurrency;
    require may_send[user_token][sender] else PolicyForbids;
    require may_send[validator_token][sender] else PolicyForbids;
    require liquidity <= lp_balance[pool][sender] else InsufficientLiquidity;
    require !lp_calc_fails else UnderOverflow;
    require lp_burn_validator <= max_u128 else InvalidAmount;
    require lp_burn_validator <= reserve_validator[user_token][validator_token] else InsufficientReserves;
    // T1C+: the burn leaves the pending fee swap's reservation in the pool.
    require reservation[user_token][validator_token] <= reserve_validator[user_token][validator_token] - lp_burn_validator else InsufficientLiquidity;
    require liquidity <= lp_supply[pool] else UnderOverflow;
    require lp_burn_user <= max_u128 else InvalidAmount;
    require lp_burn_user <= reserve_user[user_token][validator_token] else InsufficientReserves;
    // user_token.transfer(fee manager -> to), then validator_token's.
    require !token_paused[user_token] else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_send[user_token][FEE_MANAGER] && may_receive[user_token][to] else PolicyForbids;
    require !reserved_recipient[to] else AddressReserved;
    require lp_burn_user <= fm_balance[user_token] else InsufficientBalance;
    require !token_paused[validator_token] else ContractPaused;
    require may_send[validator_token][FEE_MANAGER] && may_receive[validator_token][to] else PolicyForbids;
    require lp_burn_validator <= fm_balance[validator_token] else InsufficientBalance;
    lp_balance[pool][sender] -= liquidity;
    lp_supply[pool] -= liquidity;
    reserve_user[user_token][validator_token] -= lp_burn_user;
    reserve_validator[user_token][validator_token] -= lp_burn_validator;
    fm_balance[user_token] -= lp_burn_user;
    balance[user_token][to] += lp_burn_user;
    fm_balance[validator_token] -= lp_burn_validator;
    balance[validator_token][to] += lp_burn_validator;
}

// Sells amount_out of the user token for rebalance_in of the validator token.
op rebalance_swap(sender: address, user_token: address, validator_token: address, amount_out: u256, to: address) {
    require amount_out > 0 else InvalidAmount;
    require amount_out <= MAX_REBALANCE_OUT else UnderOverflow;
    require rebalance_in <= max_u128 else InvalidAmount;
    require amount_out <= max_u128 else InvalidAmount;
    require reserve_validator[user_token][validator_token] <= max_u128 - rebalance_in else InsufficientReserves;
    require amount_out <= reserve_user[user_token][validator_token] else InvalidAmount;
    require reservation[user_token][validator_token] <= reserve_validator[user_token][validator_token] + rebalance_in else InsufficientLiquidity;
    // validator_token.system_transfer_from(fee manager, sender, rebalance_in).
    require is_tip20[validator_token] else InvalidToken;
    require !token_paused[validator_token] else ContractPaused;
    require may_send[validator_token][sender] && may_receive[validator_token][FEE_MANAGER] else PolicyForbids;
    require rebalance_in <= balance[validator_token][sender] else InsufficientBalance;
    // user_token.transfer(fee manager -> to, amount_out).
    require is_tip20[user_token] else InvalidToken;
    require !token_paused[user_token] else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_send[user_token][FEE_MANAGER] && may_receive[user_token][to] else PolicyForbids;
    require !reserved_recipient[to] else AddressReserved;
    require amount_out <= fm_balance[user_token] else InsufficientBalance;
    reserve_validator[user_token][validator_token] += rebalance_in;
    reserve_user[user_token][validator_token] -= amount_out;
    balance[validator_token][sender] -= rebalance_in;
    fm_balance[validator_token] += rebalance_in;
    fm_balance[user_token] -= amount_out;
    balance[user_token][to] += amount_out;
}

// --- protocol hooks ---------------------------------------------------------------

// Takes max_amount of the user's fee token before the transaction runs and,
// unless skip is set (skip_liquidity_check), reserves the AMM liquidity the
// fee swap will need: the direct pool, else (T5+) two hops through the user
// token's quote token.
op collect_fee_pre_tx(fee_payer: address, user_token: address, validator_token: address, max_amount: u256, skip: u256) {
    require is_tip20[user_token] else InvalidToken;
    require may_send[user_token][fee_payer] else PolicyForbids;
    require !token_paused[user_token] else ContractPaused;
    require !spending_limit_exceeded[fee_payer][user_token] else SpendingLimitExceeded;
    require max_amount <= balance[user_token][fee_payer] else InsufficientBalance;
    if skip == 0 && user_token != validator_token {
        require max_amount <= MAX_FEE_IN else UnderOverflow;
        if reserve_validator[user_token][validator_token] > 0 && reserve_validator[user_token][validator_token] >= price_out {
            balance[user_token][fee_payer] -= max_amount;
            fm_balance[user_token] += max_amount;
            fee_escrow[user_token][fee_payer] += max_amount;
            reservation[user_token][validator_token] = price_out;
        } else {
            require !no_hop[user_token][validator_token] else InsufficientLiquidity;
            require reserve_validator[user_token][quote_token[user_token]] > 0 && reserve_validator[user_token][quote_token[user_token]] >= price_out else InsufficientLiquidity;
            require reserve_validator[quote_token[user_token]][validator_token] > 0 && reserve_validator[quote_token[user_token]][validator_token] >= price_out2 else InsufficientLiquidity;
            balance[user_token][fee_payer] -= max_amount;
            fm_balance[user_token] += max_amount;
            fee_escrow[user_token][fee_payer] += max_amount;
            reservation[user_token][quote_token[user_token]] = price_out;
            reservation[quote_token[user_token]][validator_token] = price_out2;
            two_hop[user_token] = true;
            hop[user_token] = quote_token[user_token];
        }
    } else {
        balance[user_token][fee_payer] -= max_amount;
        fm_balance[user_token] += max_amount;
        fee_escrow[user_token][fee_payer] += max_amount;
    }
}

// Refunds the unused fee, swaps the spent part into the validator's token
// at M = 0.9970 per hop, and credits the validator (the beneficiary).
op collect_fee_post_tx(fee_payer: address, fee_token: address, validator_token: address, beneficiary: address, actual_spending: u256, refund_amount: u256) {
    require refund_amount <= fee_escrow[fee_token][fee_payer] else FeeAccounting;
    require actual_spending <= fee_escrow[fee_token][fee_payer] - refund_amount else FeeAccounting;
    require is_tip20[fee_token] else InvalidToken;
    require refund_amount <= fm_balance[fee_token] else InsufficientBalance;
    if fee_token == validator_token {
        fee_escrow[fee_token][fee_payer] -= refund_amount;
        fee_escrow[fee_token][fee_payer] -= actual_spending;
        fm_balance[fee_token] -= refund_amount;
        balance[fee_token][fee_payer] += refund_amount;
        collected_fees[beneficiary][fee_token] += actual_spending;
    } else {
        if two_hop[fee_token] {
            require actual_spending <= MAX_FEE_IN else UnderOverflow;
            require price_out <= reserve_validator[fee_token][hop[fee_token]] else InsufficientLiquidity;
            require actual_spending <= max_u128 else UnderOverflow;
            require reserve_user[fee_token][hop[fee_token]] <= max_u128 - actual_spending else UnderOverflow;
            require price_out2 <= reserve_validator[hop[fee_token]][validator_token] else InsufficientLiquidity;
            require price_out <= max_u128 else UnderOverflow;
            require reserve_user[hop[fee_token]][validator_token] <= max_u128 - price_out else UnderOverflow;
            fee_escrow[fee_token][fee_payer] -= refund_amount;
            fee_escrow[fee_token][fee_payer] -= actual_spending;
            fm_balance[fee_token] -= refund_amount;
            balance[fee_token][fee_payer] += refund_amount;
            reserve_user[fee_token][hop[fee_token]] += actual_spending;
            reserve_validator[fee_token][hop[fee_token]] -= price_out;
            reserve_user[hop[fee_token]][validator_token] += price_out;
            reserve_validator[hop[fee_token]][validator_token] -= price_out2;
            collected_fees[beneficiary][validator_token] += price_out2;
        } else {
            require actual_spending <= MAX_FEE_IN else UnderOverflow;
            require price_out <= reserve_validator[fee_token][validator_token] else InsufficientLiquidity;
            require actual_spending <= max_u128 else UnderOverflow;
            require reserve_user[fee_token][validator_token] <= max_u128 - actual_spending else UnderOverflow;
            fee_escrow[fee_token][fee_payer] -= refund_amount;
            fee_escrow[fee_token][fee_payer] -= actual_spending;
            fm_balance[fee_token] -= refund_amount;
            balance[fee_token][fee_payer] += refund_amount;
            reserve_user[fee_token][validator_token] += actual_spending;
            reserve_validator[fee_token][validator_token] -= price_out;
            collected_fees[beneficiary][validator_token] += price_out;
        }
    }
}
