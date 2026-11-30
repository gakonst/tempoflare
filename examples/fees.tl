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
//     any state reachable from genesis: every op keeps solvent per token
//     (the obligations in a token equal fm_balance[token]; not stated, as no
//     invariant here quantifies over a key), and every amount the fee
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
//     with require !is_fee_manager[payer] else FeeManagerPays: a caller
//     contract, never the reference's error (as FeeAccounting in post_tx);
//     an oracle keeps the fee manager out of payer arguments only.
//     is_fee_manager[a] is a == FEE_MANAGER, an extern the driver supplies
//     exactly, until the language compares an address parameter with an
//     address constant (requested); invariants are proved for any value.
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
state reserve_user: map[address][address] u256;
state reserve_validator: map[address][address] u256;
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
// a == FEE_MANAGER, supplied exactly by the driver (see the header).
extern is_fee_manager: map[address] bool;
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
// Pool reserves are u128 (Pool packs both into one slot): every op that
// grows the user-token reserve checks it against u128::MAX first
// (execute_fee_swap's apply_swap), so a reserve that starts in range stays
// in range. (The same step invariant on reserve_validator holds in the
// reference too, but stating it makes the checker lose the overflow proof
// of collect_fee_post_tx's collected_fees += price_out2, so it is left out.)
invariant reserve_user_u128[u: address][v: address]: reserve_user[u][v] <= max_u128 when old(reserve_user[u][v]) <= max_u128;

// --- IFeeManager ---------------------------------------------------------------

op set_validator_token(sender: address, token: address, beneficiary: address)
    // validator_tokens[sender].write(token), after is_tip20 and the USD check.
    modifies validator_tokens[sender]
    ensures validator_tokens[sender] == token && is_tip20[token] && usd[token]
    // Liveness, from the reference (set_validator_token): is_tip20, then
    // sender == beneficiary is CannotChangeWithinBlock, then USD.
    completes when is_tip20[token] && sender != beneficiary && usd[token]
    reverts when sender == beneficiary
{
    require is_tip20[token] else InvalidToken;
    require sender != beneficiary else CannotChangeWithinBlock;
    require usd[token] else InvalidCurrency;
    validator_tokens[sender] = token;
}

// From T3 an unchanged token skips the write and the event; the state is the
// same either way.
op set_user_token(sender: address, token: address)
    // user_tokens[sender].write(token) (T3 skips an unchanged write: same state).
    modifies user_tokens[sender]
    ensures user_tokens[sender] == token && is_tip20[token] && usd[token]
    // Reference: is_tip20, then USD (T3's unchanged-token skip never reverts).
    completes when is_tip20[token] && usd[token]
{
    require is_tip20[token] else InvalidToken;
    require usd[token] else InvalidCurrency;
    user_tokens[sender] = token;
}

// Anyone may call it; it pays the validator's whole balance, or does nothing.
op distribute_fees(validator: address, token: address)
    // Pays the whole collected balance to the validator and zeroes it, or
    // does nothing when it is zero.
    modifies collected_fees[validator][token], fm_balance[token], balance[token][validator]
    ensures collected_fees[validator][token] == 0
    ensures fm_balance[token] == old(fm_balance[token]) - old(collected_fees[validator][token])
    ensures balance[token][validator] == old(balance[token][validator]) + old(collected_fees[validator][token])
    ensures may_send[token][FEE_MANAGER] && may_receive[token][validator] && !token_paused[token] && !reserved_recipient[validator] && !invalid_recipient[validator] when collected_fees[validator][token] > 0
    // Reference: a zero balance returns Ok at once; otherwise from_address
    // (InvalidToken), then TIP20Token::transfer from the fee manager (pause,
    // Recipient::validate, TIP-403 sender and recipient, the reserved guard,
    // _transfer's balance check of the fee manager).
    completes when collected_fees[validator][token] == 0
    completes when is_tip20[token] && !token_paused[token] && !invalid_recipient[validator] && may_send[token][FEE_MANAGER] && may_receive[token][validator] && !reserved_recipient[validator] && collected_fees[validator][token] <= fm_balance[token]
{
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

op mint(sender: address, user_token: address, validator_token: address, pool: bytes32, amount: u256, to: address)
    // Deposits amount of the validator token into the pool and mints
    // liquidity LP to 'to' (first deposit also locks MIN_LIQUIDITY = 1000).
    modifies balance[validator_token][sender], fm_balance[validator_token], reserve_validator[user_token][validator_token], lp_supply[pool], lp_balance[pool][to]
    ensures reserve_validator[user_token][validator_token] == old(reserve_validator[user_token][validator_token]) + amount
    ensures balance[validator_token][sender] == old(balance[validator_token][sender]) - amount
    ensures fm_balance[validator_token] == old(fm_balance[validator_token]) + amount
    ensures lp_balance[pool][to] == old(lp_balance[pool][to]) + lp_minted && lp_minted > 0
    ensures lp_supply[pool] == old(lp_supply[pool]) + 1000 + lp_minted && amount > 2001 when reserve_user[user_token][validator_token] == 0 && reserve_validator[user_token][validator_token] == 0
    ensures lp_supply[pool] == old(lp_supply[pool]) + lp_minted when reserve_validator[user_token][validator_token] > 0
    ensures lp_supply[pool] == old(lp_supply[pool]) + lp_minted when reserve_user[user_token][validator_token] > 0
    ensures amount > 0 && usd[user_token] && usd[validator_token] && may_send[user_token][sender] && may_receive[user_token][FEE_MANAGER] && may_receive[user_token][to] && may_receive[validator_token][to] && may_send[validator_token][sender]
    // Liveness, from the reference (mint, T8+): distinct tokens, amount != 0,
    // both USD TIP-20s, TIP-403 (sender, FEE_MANAGER and 'to' on the user
    // token, 'to' on the validator token). For an empty pool, amount / 2 >
    // MIN_LIQUIDITY (amount > 2001) and the supply's checked_add of 1000.
    // Otherwise the denominator N * reserve_user / SCALE + reserve_validator
    // != 0 and the quotient. Then liquidity != 0, system_transfer_from,
    // amount <= u128, the reserve's checked_add on u128 and the LP
    // checked_adds. That success condition is not stated as completes: with
    // either branch's clause, tlc_c reports a spurious underflow of
    // max_u256 - sum(reserve_validator) - token_supply (it drops facts the
    // when-condition first read), so only the reverts clause is stated.
    reverts when user_token == validator_token
{
    require !is_fee_manager[sender] else FeeManagerPays;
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

op burn(sender: address, user_token: address, validator_token: address, pool: bytes32, liquidity: u256, to: address)
    // Burns liquidity LP of the sender and pays its pro-rata reserves to
    // 'to'; T1C+: what stays in the pool covers the pending reservation.
    modifies lp_balance[pool][sender], lp_supply[pool], reserve_user[user_token][validator_token], reserve_validator[user_token][validator_token], fm_balance[user_token], fm_balance[validator_token], balance[user_token][to], balance[validator_token][to]
    ensures lp_balance[pool][sender] == old(lp_balance[pool][sender]) - liquidity && liquidity > 0
    ensures lp_supply[pool] == old(lp_supply[pool]) - liquidity
    ensures reserve_user[user_token][validator_token] == old(reserve_user[user_token][validator_token]) - lp_burn_user
    ensures reserve_validator[user_token][validator_token] == old(reserve_validator[user_token][validator_token]) - lp_burn_validator
    ensures reservation[user_token][validator_token] <= reserve_validator[user_token][validator_token]
    ensures fm_balance[user_token] == old(fm_balance[user_token]) - lp_burn_user
    ensures fm_balance[validator_token] == old(fm_balance[validator_token]) - lp_burn_validator
    ensures balance[user_token][to] == old(balance[user_token][to]) + lp_burn_user
    ensures balance[validator_token][to] == old(balance[validator_token][to]) + lp_burn_validator
    ensures usd[user_token] && usd[validator_token] && may_send[user_token][sender] && may_send[validator_token][sender] && may_receive[user_token][to] && may_receive[validator_token][to] && !reserved_recipient[to]
    // Reference (burn, T8+): distinct tokens, liquidity != 0, both USD
    // TIP-20s, TIP-403 sender on both, liquidity <= the sender's LP balance,
    // the pro-rata quotients, validator amount <= u128 and <= its reserve,
    // T1C+ the reservation still covered, the supply's checked_sub, user
    // amount <= u128 and <= its reserve, then both transfers out of the fee
    // manager (pause, Recipient::validate, TIP-403, reserved guard, balance).
    completes when user_token != validator_token && liquidity > 0 && is_tip20[user_token] && usd[user_token] && is_tip20[validator_token] && usd[validator_token] && may_send[user_token][sender] && may_send[validator_token][sender] && liquidity <= lp_balance[pool][sender] && !lp_calc_fails && lp_burn_validator <= max_u128 && lp_burn_validator <= reserve_validator[user_token][validator_token] && reservation[user_token][validator_token] <= reserve_validator[user_token][validator_token] - lp_burn_validator && liquidity <= lp_supply[pool] && lp_burn_user <= max_u128 && lp_burn_user <= reserve_user[user_token][validator_token] && !token_paused[user_token] && !invalid_recipient[to] && may_send[user_token][FEE_MANAGER] && may_receive[user_token][to] && !reserved_recipient[to] && lp_burn_user <= fm_balance[user_token] && !token_paused[validator_token] && may_send[validator_token][FEE_MANAGER] && may_receive[validator_token][to] && lp_burn_validator <= fm_balance[validator_token]
    reverts when user_token == validator_token
    reverts when token_paused[user_token]
{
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
op rebalance_swap(sender: address, user_token: address, validator_token: address, amount_out: u256, to: address)
    // Pool takes rebalance_in of the validator token from the sender and
    // gives amount_out of the user token to 'to'; T1C+: the reserve still
    // covers the pending reservation.
    modifies reserve_validator[user_token][validator_token], reserve_user[user_token][validator_token], balance[validator_token][sender], fm_balance[validator_token], fm_balance[user_token], balance[user_token][to]
    ensures reserve_validator[user_token][validator_token] == old(reserve_validator[user_token][validator_token]) + rebalance_in
    ensures reserve_user[user_token][validator_token] == old(reserve_user[user_token][validator_token]) - amount_out && amount_out > 0
    ensures reservation[user_token][validator_token] <= reserve_validator[user_token][validator_token]
    ensures fm_balance[validator_token] == old(fm_balance[validator_token]) + rebalance_in when user_token != validator_token
    ensures fm_balance[user_token] == old(fm_balance[user_token]) - amount_out when user_token != validator_token
    ensures balance[validator_token][sender] == old(balance[validator_token][sender]) - rebalance_in when user_token != validator_token
    ensures balance[user_token][to] == old(balance[user_token][to]) + amount_out when user_token != validator_token
    ensures may_send[validator_token][sender] && may_receive[validator_token][FEE_MANAGER] && may_send[user_token][FEE_MANAGER] && may_receive[user_token][to] && !reserved_recipient[to]
    // Reference (rebalance_swap): amount_out != 0; amount_out * N must not
    // overflow (amount_out <= floor(max_u256 / 9985) = MAX_REBALANCE_OUT,
    // inclusive); amount_in and amount_out fit u128; the validator reserve's
    // checked_add on u128; amount_out <= the user reserve (checked_sub);
    // T1C+ the new validator reserve >= the reservation; then
    // system_transfer_from(sender) and the fee manager's transfer to 'to',
    // whose balance check is amount_out <= its balance (inclusive).
    // !is_fee_manager[sender] is the spec's caller contract (header).
    completes when !is_fee_manager[sender] && amount_out > 0 && amount_out <= MAX_REBALANCE_OUT && rebalance_in <= max_u128 && amount_out <= max_u128 && reserve_validator[user_token][validator_token] <= max_u128 - rebalance_in && amount_out <= reserve_user[user_token][validator_token] && reservation[user_token][validator_token] <= reserve_validator[user_token][validator_token] + rebalance_in && is_tip20[validator_token] && !token_paused[validator_token] && may_send[validator_token][sender] && may_receive[validator_token][FEE_MANAGER] && rebalance_in <= balance[validator_token][sender] && is_tip20[user_token] && !token_paused[user_token] && !invalid_recipient[to] && may_send[user_token][FEE_MANAGER] && may_receive[user_token][to] && !reserved_recipient[to] && amount_out <= fm_balance[user_token]
    reverts when token_paused[validator_token]
{
    require !is_fee_manager[sender] else FeeManagerPays;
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
op collect_fee_pre_tx(fee_payer: address, user_token: address, validator_token: address, max_amount: u256, skip: u256)
    // Escrows max_amount of the user token in the fee manager and, unless
    // skipped, reserves the fee swap's output on the direct pool or (T5+)
    // on both hops through the user token's quote token.
    modifies balance[user_token][fee_payer], fm_balance[user_token], fee_escrow[user_token][fee_payer], reservation[user_token][validator_token], reservation[user_token][quote_token[user_token]], reservation[quote_token[user_token]][validator_token], two_hop[user_token], hop[user_token]
    ensures balance[user_token][fee_payer] == old(balance[user_token][fee_payer]) - max_amount
    ensures fm_balance[user_token] == old(fm_balance[user_token]) + max_amount
    ensures fee_escrow[user_token][fee_payer] == old(fee_escrow[user_token][fee_payer]) + max_amount
    ensures is_tip20[user_token] && may_send[user_token][fee_payer] && !token_paused[user_token]
    ensures reservation[user_token][validator_token] == price_out when skip == 0 && user_token != validator_token && reserve_validator[user_token][validator_token] > 0 && reserve_validator[user_token][validator_token] >= price_out
    ensures two_hop[user_token] && hop[user_token] == quote_token[user_token] && reservation[user_token][quote_token[user_token]] == price_out && reservation[quote_token[user_token]][validator_token] == price_out2 when skip == 0 && user_token != validator_token && reserve_validator[user_token][validator_token] < price_out
    ensures two_hop[user_token] && hop[user_token] == quote_token[user_token] && reservation[user_token][quote_token[user_token]] == price_out && reservation[quote_token[user_token]][validator_token] == price_out2 when skip == 0 && user_token != validator_token && reserve_validator[user_token][validator_token] == 0
    ensures reservation[user_token][validator_token] == old(reservation[user_token][validator_token]) && hop[user_token] == old(hop[user_token]) when skip > 0
    // Reference (collect_fee_pre_tx, T8+): from_address, TIP-403 sender,
    // transfer_fee_pre_tx (pause, spending limit, balance), then unless
    // skipped plan_fee_route: the same token needs nothing; otherwise
    // compute_amount_out's checked_mul (max_amount * 9970 overflows above
    // MAX_FEE_IN, inclusive bound) and a pool with reserve != 0 && reserve
    // >= its output (has_enough_reserve_validator_token, inclusive): direct,
    // else (T5+) both legs through a usable quote token.
    // !is_fee_manager[fee_payer] is the spec's caller contract (header).
    completes when !is_fee_manager[fee_payer] && is_tip20[user_token] && may_send[user_token][fee_payer] && !token_paused[user_token] && !spending_limit_exceeded[fee_payer][user_token] && max_amount <= balance[user_token][fee_payer] && skip != 0
    completes when !is_fee_manager[fee_payer] && is_tip20[user_token] && may_send[user_token][fee_payer] && !token_paused[user_token] && !spending_limit_exceeded[fee_payer][user_token] && max_amount <= balance[user_token][fee_payer] && user_token == validator_token
    completes when !is_fee_manager[fee_payer] && is_tip20[user_token] && may_send[user_token][fee_payer] && !token_paused[user_token] && !spending_limit_exceeded[fee_payer][user_token] && max_amount <= balance[user_token][fee_payer] && max_amount <= MAX_FEE_IN && reserve_validator[user_token][validator_token] > 0 && reserve_validator[user_token][validator_token] >= price_out
    completes when !is_fee_manager[fee_payer] && is_tip20[user_token] && may_send[user_token][fee_payer] && !token_paused[user_token] && !spending_limit_exceeded[fee_payer][user_token] && max_amount <= balance[user_token][fee_payer] && max_amount <= MAX_FEE_IN && !no_hop[user_token][validator_token] && reserve_validator[user_token][quote_token[user_token]] > 0 && reserve_validator[user_token][quote_token[user_token]] >= price_out && reserve_validator[quote_token[user_token]][validator_token] > 0 && reserve_validator[quote_token[user_token]][validator_token] >= price_out2
    reverts when skip == 0 && user_token != validator_token && max_amount > MAX_FEE_IN
{
    require !is_fee_manager[fee_payer] else FeeManagerPays;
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
op collect_fee_post_tx(fee_payer: address, fee_token: address, validator_token: address, beneficiary: address, actual_spending: u256, refund_amount: u256)
    // Refunds refund_amount from the escrow, swaps actual_spending into the
    // validator's token (M per hop) and credits the beneficiary with it.
    modifies fee_escrow[fee_token][fee_payer], fm_balance[fee_token], balance[fee_token][fee_payer], collected_fees[beneficiary][validator_token], reserve_user[fee_token][validator_token], reserve_validator[fee_token][validator_token], reserve_user[fee_token][hop[fee_token]], reserve_validator[fee_token][hop[fee_token]], reserve_user[hop[fee_token]][validator_token], reserve_validator[hop[fee_token]][validator_token]
    ensures fee_escrow[fee_token][fee_payer] == old(fee_escrow[fee_token][fee_payer]) - refund_amount - actual_spending
    ensures fm_balance[fee_token] == old(fm_balance[fee_token]) - refund_amount
    ensures balance[fee_token][fee_payer] == old(balance[fee_token][fee_payer]) + refund_amount
    ensures collected_fees[beneficiary][fee_token] == old(collected_fees[beneficiary][fee_token]) + actual_spending when fee_token == validator_token
    ensures collected_fees[beneficiary][validator_token] == old(collected_fees[beneficiary][validator_token]) + price_out && reserve_user[fee_token][validator_token] == old(reserve_user[fee_token][validator_token]) + actual_spending && reserve_validator[fee_token][validator_token] == old(reserve_validator[fee_token][validator_token]) - price_out when fee_token != validator_token && !two_hop[fee_token]
    ensures collected_fees[beneficiary][validator_token] == old(collected_fees[beneficiary][validator_token]) + price_out2 when fee_token != validator_token && two_hop[fee_token]
    ensures reserve_user[fee_token][hop[fee_token]] == old(reserve_user[fee_token][hop[fee_token]]) + actual_spending && reserve_validator[fee_token][hop[fee_token]] == old(reserve_validator[fee_token][hop[fee_token]]) - price_out && reserve_user[hop[fee_token]][validator_token] == old(reserve_user[hop[fee_token]][validator_token]) + price_out && reserve_validator[hop[fee_token]][validator_token] == old(reserve_validator[hop[fee_token]][validator_token]) - price_out2 when fee_token != validator_token && two_hop[fee_token] && hop[fee_token] != fee_token
    // Reference (collect_fee_post_tx): from_address(fee_token) first
    // (InvalidToken), the refund out of the fee manager's balance, then per
    // hop execute_fee_swap (out <= the validator reserve, amounts fit u128,
    // the user reserve's checked_add on u128); actual_spending <= MAX_FEE_IN
    // is compute_amount_out's checked_mul. The FeeAccounting checks are the
    // handler's contract (refund + actual <= the escrow). That success
    // condition (per route) is not stated as completes: with any route's
    // clause, tlc_c reports a spurious overflow of collected_fees += ... (it
    // drops facts the when-condition first read), so only the reverts
    // clause is stated.
    reverts when !is_tip20[fee_token]
{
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
