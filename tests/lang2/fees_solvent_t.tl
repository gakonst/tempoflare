// examples/fees.tl with the per-token solvency invariant solvent_t (keyed
// by token) in place of the global solvent: accepted op by op for every op
// but collect_fee_post_tx, whose two-hop path needs more than the checker's
// 64 symbolic values (requested from lang2; the golden flips to ok then).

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
//     balance[token][holder] for every holder, and for the fee manager
//     fm_balance[token], its holdings that back its obligations (solvent),
//     plus balance[token][FEE_MANAGER], its surplus. The reference's
//     balanceOf(FEE_MANAGER) on a token is fm_balance[token] +
//     balance[token][FEE_MANAGER]. The TIP-20 side's own verdicts (pause,
//     TIP-403 policy, Recipient::validate, the reserved receive-policy guard,
//     AccountKeychain spending limits) are extern. tip20.tl proves those
//     checks; here they gate the fee manager's moves in the reference order
//     of TIP20Token::{transfer, system_transfer_from, transfer_fee_pre_tx,
//     transfer_fee_post_tx}.
//   - the fee manager as a recipient: validator in distribute_fees, to in
//     burn and rebalance_swap, fee_payer (the refund's recipient) in
//     collect_fee_post_tx; to in mint only receives LP tokens. The
//     reference then transfers from the fee manager to itself: every check
//     runs as for any recipient (pause, Recipient::validate on the fee
//     manager, TIP-403 with the fee manager as sender and recipient, the
//     reserved guard, and _transfer's balance check of the fee manager), and
//     _transfer debits and credits the same slot, so its balance is
//     unchanged while the obligation the transfer paid (collected fees, pool
//     reserves, escrow) is gone. Here the same code moves the amount from
//     fm_balance to balance[token][FEE_MANAGER]: the reference's balanceOf
//     is unchanged, and the paid-off obligation's backing becomes surplus,
//     so solvent stays an equality. Nothing spends the surplus. The balance
//     check of the fee manager reads fm_balance alone where the reference
//     reads its whole balance; they agree because no such check can fail in
//     any state reachable from genesis: every op keeps solvent_t, solvency
//     per token (the obligations in token t equal fm_balance[t]), and every
//     amount the fee
//     manager pays is already checked to be at most one obligation entry in
//     that token (the validator's collected fees, a pool reserve, the payer's
//     escrow).
//   - the fee manager as a payer: sender in mint and rebalance_swap
//     (system_transfer_from's from) and fee_payer in collect_fee_pre_tx.
//     The chain never produces that input (no transaction is signed by, or
//     sponsored from, the fee manager's address, and the fee manager never
//     calls its own ABI). If it did, the reference would check the amount
//     against the fee manager's whole balance and credit a pool reserve or
//     fee escrow while moving nothing: obligations in that token above its
//     holdings, which no solvency statement survives. Each such op opens
//     with require payer != FEE_MANAGER else FeeManagerPays: a caller
//     contract, never the reference's error (as FeeAccounting in post_tx);
//     an oracle keeps the fee manager out of payer arguments only.
//   - pools: Pool reserves (u128 cells, as in the reference; every write is
//     proved <= max_u128 from the reference's own try_into and checked-add
//     checks), keyed by the directional pair with the reserve's own token
//     first, so solvent_t sums a token's obligations as rows:
//     reserve_user[user_token][validator_token] and
//     reserve_validator[validator_token][user_token]. Collected fees are
//     collected_fees[token][validator] for the same reason (the reference
//     keys both [validator][token]-style; the layout is this model's). The
//     T1C reservation is u128 (reserve_pool_liquidity takes a u128). LP
//     state is keyed by the pool id
//     (keccak256 of the pair, computed by the caller), as the reference keys
//     it: lp_supply[pool] and lp_balance[pool][holder].
//   - transient storage (pending_fee_swap_reservation, two_hop_intermediate)
//     is state that the driver clears between transactions; the intermediate
//     is keyed by the user token (the one pre_tx and post_tx share in a
//     transaction), with a bool saying whether pre_tx routed through it.
//   - get_validator_token(beneficiary) (the stored token, or pathUSD when
//     unset) is resolved by the caller: the hooks take validator_token.
//
// Price math. The fee swap and rebalance prices are the reference's exact
// expressions (amm.rs compute_amount_out and rebalance_swap): a constant
// multiplication the checker proves cannot overflow, under the reference's
// own UnderOverflow check (MAX_FEE_IN, MAX_REBALANCE_OUT: dropping one is
// rejected), then a floor division:
//   price_out    = actual_spending (or max_amount) * 9970 / 10000
//   price_out2   = price_out * 9970 / 10000         (two-hop second leg)
//   rebalance_in = amount_out * 9985 / 10000 + 1
// Rounding favours the pool, proved: each swap writes its rounding gain to a
// ghost (fee_rounding, fee_rounding2, rebalance_rounding) as a u256
// subtraction the checker must prove does not underflow, which is exactly
// price_out * 10000 <= amount_in * 9970 (the swapper gets at most the exact
// price) and rebalance_in * 10000 > amount_out * 9985 (the rebalancer pays
// more than the exact price).
// LP math stays extern (a product of state); the driver supplies it for the
// call and every invariant is proved for any value of it:
//   lp_minted        = floor(amount / 2) - 1000 on a pool's first deposit,
//                      else floor(amount * lp_supply / (V + floor(9985 * U / 10000)))
//   lp_burn_user     = floor(liquidity * U / lp_supply)
//   lp_burn_validator= floor(liquidity * V / lp_supply)
//   lp_calc_fails    = the mint or burn quotient's checked_mul/checked_div fails
// Not proved: LP-share value (a pool's reserves per LP token never fall on
// mint or burn), a statement about products of state.
//
// Invariants proved for every op, alias case and path:
//   - moves: every op only moves TIP-20 balances; none mints or burns (the
//     sum of every holder's balance, the fee manager's included, is the
//     ghost token_supply, which no op writes);
//   - solvent_t: per token t, the fee manager's obligations in t (pool
//     reserves held in t, fees collected in t, fees escrowed in t between
//     pre_tx and post_tx) equal its backing holdings of t, fm_balance[t];
//   - solvent: the same summed over tokens (implied by solvent_t; kept as
//     the cheap global statement);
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
// [token][validator]
state collected_fees: map[address][address] u256;
// [user_token][validator_token] and [validator_token][user_token]
state reserve_user: map[address][address] u128;
state reserve_validator: map[address][address] u128;
state lp_supply: map[bytes32] u256;
state lp_balance: map[bytes32][address] u256;
// Transient (T1C+, T5+).
state reservation: map[address][address] u128;
state two_hop: map[address] bool;
state hop: map[address] address;
// TIP-20 balances the fee manager moves.
state balance: map[address][address] u256;
state fm_balance: map[address] u256;
// Ghosts.
state fee_escrow: map[address][address] u256;
state token_supply: u256;
// The pool's rounding gain on the last fee swap (per leg) and rebalance.
state fee_rounding: u256;
state fee_rounding2: u256;
state rebalance_rounding: u256;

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
// LP math (see the header).
extern lp_minted: u256;
extern lp_burn_user: u256;
extern lp_burn_validator: u256;
extern lp_calc_fails: bool;

invariant moves: sum(balance) + sum(fm_balance) == token_supply;
invariant solvent_t[t: address]: sum(reserve_user[t]) + sum(reserve_validator[t]) + sum(collected_fees[t]) + sum(fee_escrow[t]) == fm_balance[t];
invariant lp: sum(lp_balance) <= sum(lp_supply);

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
    if collected_fees[token][validator] > 0 {
        require is_tip20[token] else InvalidToken;
        require !token_paused[token] else ContractPaused;
        require !invalid_recipient[validator] else InvalidRecipient;
        require may_send[token][FEE_MANAGER] && may_receive[token][validator] else PolicyForbids;
        require !reserved_recipient[validator] else AddressReserved;
        require collected_fees[token][validator] <= fm_balance[token] else InsufficientBalance;
        let amount = collected_fees[token][validator];
        collected_fees[token][validator] = 0;
        fm_balance[token] -= amount;
        balance[token][validator] += amount;
    }
}

// --- ITIPFeeAMM ----------------------------------------------------------------

op mint(sender: address, user_token: address, validator_token: address, pool: bytes32, amount: u256, to: address) {
    require sender != FEE_MANAGER else FeeManagerPays;
    require user_token != validator_token else IdenticalAddresses;
    require amount > 0 else InvalidAmount;
    require is_tip20[user_token] else InvalidToken;
    require usd[user_token] else InvalidCurrency;
    require is_tip20[validator_token] else InvalidToken;
    require usd[validator_token] else InvalidCurrency;
    require may_send[user_token][sender] && may_receive[user_token][FEE_MANAGER] && may_receive[user_token][to] else PolicyForbids;
    require may_receive[validator_token][to] else PolicyForbids;
    if reserve_user[user_token][validator_token] == 0 && reserve_validator[validator_token][user_token] == 0 {
        // First deposit: amount / 2 must exceed MIN_LIQUIDITY, which is locked.
        require amount > 2001 else InsufficientLiquidity;
        require lp_supply[pool] <= max_u256 - 1000 else UnderOverflow;
        require lp_minted > 0 else InsufficientLiquidity;
        require !token_paused[validator_token] else ContractPaused;
        require may_send[validator_token][sender] && may_receive[validator_token][FEE_MANAGER] else PolicyForbids;
        require amount <= balance[validator_token][sender] else InsufficientBalance;
        require amount <= max_u128 else InvalidAmount;
        require reserve_validator[validator_token][user_token] <= max_u128 - amount else InvalidAmount;
        require lp_minted <= max_u256 - 1000 - lp_supply[pool] else UnderOverflow;
        require lp_minted <= max_u256 - lp_balance[pool][to] else UnderOverflow;
        balance[validator_token][sender] -= amount;
        fm_balance[validator_token] += amount;
        reserve_validator[validator_token][user_token] += amount;
        lp_supply[pool] += 1000;
        lp_supply[pool] += lp_minted;
        lp_balance[pool][to] += lp_minted;
    } else {
        // V + floor(9985 * U / 10000) is zero only when V == 0 and U <= 1.
        if reserve_validator[validator_token][user_token] == 0 {
            require reserve_user[user_token][validator_token] >= 2 else DivisionByZero;
        }
        require !lp_calc_fails else InvalidSwapCalculation;
        require lp_minted > 0 else InsufficientLiquidity;
        require !token_paused[validator_token] else ContractPaused;
        require may_send[validator_token][sender] && may_receive[validator_token][FEE_MANAGER] else PolicyForbids;
        require amount <= balance[validator_token][sender] else InsufficientBalance;
        require amount <= max_u128 else InvalidAmount;
        require reserve_validator[validator_token][user_token] <= max_u128 - amount else InvalidAmount;
        require lp_minted <= max_u256 - lp_supply[pool] else UnderOverflow;
        require lp_minted <= max_u256 - lp_balance[pool][to] else UnderOverflow;
        balance[validator_token][sender] -= amount;
        fm_balance[validator_token] += amount;
        reserve_validator[validator_token][user_token] += amount;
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
    require lp_burn_validator <= reserve_validator[validator_token][user_token] else InsufficientReserves;
    // T1C+: the burn leaves the pending fee swap's reservation in the pool.
    require reservation[user_token][validator_token] <= reserve_validator[validator_token][user_token] - lp_burn_validator else InsufficientLiquidity;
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
    reserve_validator[validator_token][user_token] -= lp_burn_validator;
    fm_balance[user_token] -= lp_burn_user;
    balance[user_token][to] += lp_burn_user;
    fm_balance[validator_token] -= lp_burn_validator;
    balance[validator_token][to] += lp_burn_validator;
}

// Sells amount_out of the user token for rebalance_in of the validator token.
op rebalance_swap(sender: address, user_token: address, validator_token: address, amount_out: u256, to: address) {
    require sender != FEE_MANAGER else FeeManagerPays;
    require amount_out > 0 else InvalidAmount;
    require amount_out <= MAX_REBALANCE_OUT else UnderOverflow;
    let rebalance_in = amount_out * 9985 / 10000 + 1;
    require rebalance_in <= max_u128 else InvalidAmount;
    require amount_out <= max_u128 else InvalidAmount;
    require reserve_validator[validator_token][user_token] <= max_u128 - rebalance_in else InsufficientReserves;
    require amount_out <= reserve_user[user_token][validator_token] else InvalidAmount;
    require reservation[user_token][validator_token] <= reserve_validator[validator_token][user_token] + rebalance_in else InsufficientLiquidity;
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
    reserve_validator[validator_token][user_token] += rebalance_in;
    reserve_user[user_token][validator_token] -= amount_out;
    rebalance_rounding = rebalance_in * 10000 - amount_out * 9985 - 1;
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
    require fee_payer != FEE_MANAGER else FeeManagerPays;
    require is_tip20[user_token] else InvalidToken;
    require may_send[user_token][fee_payer] else PolicyForbids;
    require !token_paused[user_token] else ContractPaused;
    require !spending_limit_exceeded[fee_payer][user_token] else SpendingLimitExceeded;
    require max_amount <= balance[user_token][fee_payer] else InsufficientBalance;
    if skip == 0 && user_token != validator_token {
        require max_amount <= MAX_FEE_IN else UnderOverflow;
        let price_out = max_amount * 9970 / 10000;
        if reserve_validator[validator_token][user_token] > 0 && reserve_validator[validator_token][user_token] >= price_out {
            balance[user_token][fee_payer] -= max_amount;
            fm_balance[user_token] += max_amount;
            fee_escrow[user_token][fee_payer] += max_amount;
            reservation[user_token][validator_token] = price_out;
        } else {
            require !no_hop[user_token][validator_token] else InsufficientLiquidity;
            let price_out2 = price_out * 9970 / 10000;
            require reserve_validator[quote_token[user_token]][user_token] > 0 && reserve_validator[quote_token[user_token]][user_token] >= price_out else InsufficientLiquidity;
            require reserve_validator[validator_token][quote_token[user_token]] > 0 && reserve_validator[validator_token][quote_token[user_token]] >= price_out2 else InsufficientLiquidity;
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
        collected_fees[fee_token][beneficiary] += actual_spending;
    } else {
        require actual_spending <= MAX_FEE_IN else UnderOverflow;
        let price_out = actual_spending * 9970 / 10000;
        if two_hop[fee_token] {
            let price_out2 = price_out * 9970 / 10000;
            require price_out <= reserve_validator[hop[fee_token]][fee_token] else InsufficientLiquidity;
            require actual_spending <= max_u128 else UnderOverflow;
            require reserve_user[fee_token][hop[fee_token]] <= max_u128 - actual_spending else UnderOverflow;
            require price_out2 <= reserve_validator[validator_token][hop[fee_token]] else InsufficientLiquidity;
            require price_out <= max_u128 else UnderOverflow;
            require reserve_user[hop[fee_token]][validator_token] <= max_u128 - price_out else UnderOverflow;
            fee_escrow[fee_token][fee_payer] -= refund_amount;
            fee_escrow[fee_token][fee_payer] -= actual_spending;
            fm_balance[fee_token] -= refund_amount;
            balance[fee_token][fee_payer] += refund_amount;
            reserve_user[fee_token][hop[fee_token]] += actual_spending;
            reserve_validator[hop[fee_token]][fee_token] -= price_out;
            reserve_user[hop[fee_token]][validator_token] += price_out;
            reserve_validator[validator_token][hop[fee_token]] -= price_out2;
            collected_fees[validator_token][beneficiary] += price_out2;
            fee_rounding = actual_spending * 9970 - price_out * 10000;
            fee_rounding2 = price_out * 9970 - price_out2 * 10000;
        } else {
            require price_out <= reserve_validator[validator_token][fee_token] else InsufficientLiquidity;
            require actual_spending <= max_u128 else UnderOverflow;
            require reserve_user[fee_token][validator_token] <= max_u128 - actual_spending else UnderOverflow;
            fee_escrow[fee_token][fee_payer] -= refund_amount;
            fee_escrow[fee_token][fee_payer] -= actual_spending;
            fm_balance[fee_token] -= refund_amount;
            balance[fee_token][fee_payer] += refund_amount;
            reserve_user[fee_token][validator_token] += actual_spending;
            reserve_validator[validator_token][fee_token] -= price_out;
            collected_fees[validator_token][beneficiary] += price_out;
            fee_rounding = actual_spending * 9970 - price_out * 10000;
        }
    }
}
