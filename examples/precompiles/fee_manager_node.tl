// TIP Fee Manager / Fee AMM, node-bound (gen0): the selectors of Tempo's
// TipFeeManager (crates/precompiles/src/tip_fee_manager/{mod,amm,
// dispatch}.rs) that the node runs from this program, over the reference's
// real storage layout, every selector (node abi_group PA_FEE); node/pc_fee.tl
// keeps the host steps. examples/fees.tl is the model
// of the fee path the oracle checks; this program binds storage, so its
// cells are the reference's fields:
//   slot 0 validator_tokens: Mapping<Address, Address>
//   slot 1 user_tokens: Mapping<Address, Address>
//   slot 2 collected_fees: Mapping<Address, Mapping<Address, U256>>
//   slot 3 pools: Mapping<B256, Pool> (reserve_user_token u128 at bytes
//          16..31, reserve_validator_token u128 at bytes 0..15)
//   slot 4 total_supply: Mapping<B256, U256>
//   slot 5 liquidity_balances: Mapping<B256, Mapping<Address, U256>>
// Slice 1: the AMM constants (M, N, SCALE, MIN_LIQUIDITY) and the storage
// views: userTokens, validatorTokens (PATH_USD when unset: mod.rs
// get_validator_token's unwrap_or), collectedFees, pools, totalSupply and
// liquidityBalances. A view returns its cell as the reference's getter
// does: an address as its 20 low bytes, a U256 whole, a pool's two u128
// halves as two words, each read one metered SLOAD.
// Slice 2: setUserToken and setValidatorToken (mod.rs set_user_token,
// set_validator_token): the token is a deployed TIP-20 (TIP20Factory::
// is_tip20: its prefix and code, a metered host input), for a validator not
// this block's beneficiary (CannotChangeWithinBlock), and a USD one
// (validate_usd_currency: currency() == "USD", every chunk of the string
// metered); then the write and its event. From T3 setUserToken first reads
// the user's token and, when it is the same, neither writes nor logs
// (step, the ghost the event's when reads).
// Slice 3: distributeFees(validator, token) (mod.rs distribute_fees): TIP-1060
// credit minting off for the rest of the call (dist_begin, a host input read
// first), the collected fees read; when nonzero, zeroed, then (step, a hook
// host step where the op writes it) the amount kept for the emit step after
// the op: TIP20Token::from_address (InvalidToken), the transfer to the
// validator and FeesDistributed, in the reference's order.
// Slice 4: getPoolId(userToken, validatorToken) and getPool (amm.rs
// pool_id: keccak256 of the two padded addresses, unmetered; the abi's
// witness pool_id, which fe_pid_host computes into pool_id_of), getPool the
// pools view at it.
// Slice 5: rebalanceSwap(userToken, validatorToken, amountOut, to) (amm.rs
// rebalance_swap): InvalidAmount for 0; the pool read (one metered SLOAD of
// its packed word); amount_in = amount_out * N / SCALE + 1 (Panic(0x11) for
// the product past u256); InvalidAmount for amount_in or amount_out past
// u128; InsufficientReserves for the validator reserve's sum past u128;
// InvalidAmount for a user reserve below amount_out; from T1C
// InsufficientLiquidity below the pool's pending fee-swap reservation (a
// metered host input, transient slot 6); the pool written (its struct
// store: pre-T4 its group loaded first); then the node's step after the op
// (node/pc_fee.tl fe_rebal_em): TIP20Token::from_address(validatorToken)
// (InvalidToken), system_transfer_from(fee manager, caller, amount_in),
// credit minting off, TIP20Token::from_address(userToken), its transfer of
// amount_out to to, RebalanceSwap; amount_in returned.
// Slice 6: burn(userToken, validatorToken, liquidity, to) (amm.rs burn):
// IdenticalAddresses, InvalidAmount for 0; validate_usd_currency of each
// (usd_ok: InvalidToken for a non-TIP-20 prefix, then currency(), metered);
// from T8 the caller authorized as a sender under each token's policy
// (sender_ok: PolicyForbids, metered; true before); the caller's LP balance
// (InsufficientLiquidity below liquidity); the pool and total_supply read
// (calculate_burn_amounts: liquidity * reserve / total_supply, Panic(0x11)
// for either product past u256 or a zero supply); InvalidAmount for the
// validator amount past u128, InsufficientReserves past its reserve, from
// T1C InsufficientLiquidity below the reservation; the LP balance written,
// total_supply read again and written (Panic(0x11) below liquidity); then
// the user amount's (InvalidAmount, InsufficientReserves) and the pool
// written. The transfers to to and the Burn event are the node's step after
// the op (fe_burn_em); the two amounts returned.
// Slice 7: mint(userToken, validatorToken, amountValidatorToken, to)
// (amm.rs mint): IdenticalAddresses, InvalidAmount for 0, validate_usd_currency
// of each (usd_ok); from T8 the user token's policy authorizing the caller
// as a sender and the fee manager and to as recipients, the validator
// token's to as a recipient (mint_ut_ok, mint_vt_ok: PolicyForbids,
// metered); the pool and total_supply read; for an empty pool
// InsufficientLiquidity for half the amount at most MIN_LIQUIDITY, the
// supply plus MIN_LIQUIDITY (Panic(0x11) past u256) written and the
// liquidity half less it; else amount * supply / (V + N * U / SCALE)
// (DivisionByZero for a zero denominator, InvalidSwapCalculation for the
// product past u256); InsufficientLiquidity for none; the host step step
// (fe_mint_xfer: system_transfer_from(fee manager, caller, amount) on the
// validator token) where the reference transfers; InvalidAmount for the
// amount or the validator reserve past u128; the pool written, the supply
// plus the liquidity and to's LP balance plus it (Panic(0x11) past u256).
// The Mint event is the node's step after the op (fe_mint_em); the
// liquidity returned.
ledger fee_manager_node;

const M: u256 = 9970;
const N: u256 = 9985;
const SCALE: u256 = 10000;
const MIN_LIQUIDITY: u256 = 1000;
const PATH_USD: address = 0x20c0000000000000000000000000000000000000;

state validator_tokens: map[address] address;
state user_tokens: map[address] address;
state collected_fees: map[address][address] u256;
state pool_user: map[bytes32] u256;
state pool_validator: map[bytes32] u256;
state total_supply: map[bytes32] u256;
state liquidity_balances: map[bytes32][address] u256;
// a per-call word (gen0 has four ghost words): set_user_token's 1 when it
// wrote its cell (the event's when), distribute_fees' amount (a hook host
// step there, node hook)
state step: u256;
// the call's return words (ghosts, not storage)
state out: u256;
state out_b: u256;
state out_addr: address;

// TIP20Factory::is_tip20(token), validate_usd_currency's currency check,
// and the block's beneficiary (host inputs, read as the ops reach them)
extern is_tip20: map[address] bool;
extern is_usd: map[address] bool;
extern is_coinbase: map[address] bool;
// pool_id(user_token, validator_token), the abi's witness (tl has no hashing)
extern pool_id_of: bytes32;
// distribute_fees' first step (np_nomint), true
extern dist_begin: map[address] bool;
// before T3: setUserToken writes without reading first
extern pre_t3: bool;
// pending_fee_swap_reservation[pool] (transient slot 6, read from T1C; 0
// before), a metered host input
extern reserved: map[bytes32] u256;
// burn's validate_usd_currency(token) (InvalidToken for a non-TIP-20
// prefix, the host's revert; else currency() == "USD", metered) and, from
// T8, the caller authorized as a sender under the token's policy
// (PolicyForbids, the host's revert; true before T8), metered host inputs
extern usd_ok: map[address] bool;
extern sender_ok: map[address] bool;
// mint's T8 authorizations (PolicyForbids, the host's revert; true before
// T8): the user token's (caller sender, fee manager and to recipients) and
// the validator token's (to recipient), metered host inputs
extern mint_ut_ok: map[address] bool;
extern mint_vt_ok: map[address] bool;
// a pool's reserves are u128s (the packed word's halves)
invariant pool_user_u128[k: bytes32]: pool_user[k] <= 340282366920938463463374607431768211455;
invariant pool_validator_u128[k: bytes32]: pool_validator[k] <= 340282366920938463463374607431768211455;
// LP tokens held never exceed LP supply, summed over pools (fees.tl's lp:
// an empty pool's first mint adds MIN_LIQUIDITY to its supply and to no
// holder). fees.tl's moves and solvent (the TIP-20 balances the fee
// manager holds equal its reserves plus collected and escrowed fees) do not
// hold of this program: it has no TIP-20 balance cells, since every token
// move is a host step on the token's own contract (fe_rebal_em,
// fe_burn_em, fe_mint_xfer, distribute_fees' transfer), and the fee
// collection that credits collected_fees runs in node/pc_fee.tl, not here.
// What this program states instead is each op's exact effect on the pool,
// LP and fee cells (its ensures), with the amount it hands its host step
// (out, out_b, step) tied to them.
invariant lp: sum(liquidity_balances) <= sum(total_supply);

op m() {
    out = M;
}

op n() {
    out = N;
}

op scale() {
    out = SCALE;
}

op min_liquidity() {
    out = MIN_LIQUIDITY;
}

op user_token(user: address) {
    out_addr = user_tokens[user];
}

// get_validator_token: the stored token, else PATH_USD
op validator_token(validator: address) {
    out_addr = validator_tokens[validator];
    if out_addr == 0 {
        out_addr = PATH_USD;
    }
}

op collected_fee(validator: address, token: address) {
    out = collected_fees[validator][token];
}

op pool(pool_id: bytes32) {
    out = pool_user[pool_id];
    out_b = pool_validator[pool_id];
}

op get_pool_id(utoken: address, vtoken: address, pool_id: bytes32) {
}

op get_pool(utoken: address, vtoken: address, pool_id: bytes32) {
    out = pool_user[pool_id];
    out_b = pool_validator[pool_id];
}

op get_total_supply(pool_id: bytes32) {
    out = total_supply[pool_id];
}

op liquidity_balance(pool_id: bytes32, user: address) {
    out = liquidity_balances[pool_id][user];
}

op set_user_token(sender: address, token: address)
    modifies user_tokens[sender], step
    ensures user_tokens[sender] == token
{
    require is_tip20[token] else InvalidToken;
    require is_usd[token] else InvalidCurrency;
    if pre_t3 {
        user_tokens[sender] = token;
        step = 1;
    } else {
        if user_tokens[sender] == token {
            step = 0;
        } else {
            user_tokens[sender] = token;
            step = 1;
        }
    }
}

op set_validator_token(sender: address, token: address)
    modifies validator_tokens[sender]
    ensures validator_tokens[sender] == token
{
    require is_tip20[token] else InvalidToken;
    require !is_coinbase[sender] else CannotChangeWithinBlock;
    require is_usd[token] else InvalidCurrency;
    validator_tokens[sender] = token;
}

// rebalanceSwap (amm.rs rebalance_swap): the checks and the pool's write;
// the transfers and the event are the node's step after the op
op rebalance_swap(utoken: address, vtoken: address, amount_out: u256, to: address, sender: address, pool_id: bytes32)
    modifies pool_validator[pool_id], pool_user[pool_id], out
    ensures pool_validator[pool_id] == old(pool_validator[pool_id]) + out && pool_user[pool_id] == old(pool_user[pool_id]) - amount_out
{
    require amount_out != 0 else InvalidAmount;
    let rv = pool_validator[pool_id];
    let ru = pool_user[pool_id];
    require amount_out <= 11596603829475833292295541813589174547147720046634007415068360942204619893 else UnderOverflow;
    let amount_in = amount_out * N / SCALE + 1;
    require amount_in <= 340282366920938463463374607431768211455 else InvalidAmount;
    require amount_out <= 340282366920938463463374607431768211455 else InvalidAmount;
    require rv + amount_in <= 340282366920938463463374607431768211455 else InsufficientReserves;
    require ru >= amount_out else InvalidAmount;
    require rv + amount_in >= reserved[pool_id] else InsufficientLiquidity;
    pool_validator[pool_id] = rv + amount_in;
    pool_user[pool_id] = ru - amount_out;
    out = amount_in;
}

// burn (amm.rs burn): the checks and the LP balance's, total supply's and
// pool's writes; the transfers and the event are the node's step after the
// op
op burn(utoken: address, vtoken: address, liquidity: u256, to: address, sender: address, pool_id: bytes32) rollback
    modifies liquidity_balances[pool_id][sender], total_supply[pool_id], pool_user[pool_id], pool_validator[pool_id], out, out_b
    ensures liquidity_balances[pool_id][sender] == old(liquidity_balances[pool_id][sender]) - liquidity && total_supply[pool_id] == old(total_supply[pool_id]) - liquidity
    ensures pool_user[pool_id] == old(pool_user[pool_id]) - out && pool_validator[pool_id] == old(pool_validator[pool_id]) - out_b
{
    require utoken != vtoken else IdenticalAddresses;
    require liquidity != 0 else InvalidAmount;
    require usd_ok[utoken] else InvalidCurrency;
    require usd_ok[vtoken] else InvalidCurrency;
    require sender_ok[utoken] else Unreachable;
    require sender_ok[vtoken] else Unreachable;
    let bal = liquidity_balances[pool_id][sender];
    require bal >= liquidity else InsufficientLiquidity;
    let ru = pool_user[pool_id];
    let rv = pool_validator[pool_id];
    let ts = total_supply[pool_id];
    if ru > 0 {
        require liquidity <= max_u256 / ru else UnderOverflow;
    }
    require ts > 0 else UnderOverflow;
    let au = liquidity * ru / ts;
    if rv > 0 {
        require liquidity <= max_u256 / rv else UnderOverflow;
    }
    let av = liquidity * rv / ts;
    require av <= 340282366920938463463374607431768211455 else InvalidAmount;
    require rv >= av else InsufficientReserves;
    require rv - av >= reserved[pool_id] else InsufficientLiquidity;
    liquidity_balances[pool_id][sender] = bal - liquidity;
    let ts2 = total_supply[pool_id];
    require ts2 >= liquidity else UnderOverflow;
    total_supply[pool_id] = ts2 - liquidity;
    require au <= 340282366920938463463374607431768211455 else InvalidAmount;
    require ru >= au else InsufficientReserves;
    pool_user[pool_id] = ru - au;
    pool_validator[pool_id] = rv - av;
    out = au;
    out_b = av;
}

// mint (amm.rs mint): the checks, the liquidity and the writes; the
// validator token's transfer is the host step step (where the reference
// transfers), the event the node's step after the op; out the liquidity,
// out_b the supply it adds to
op mint(utoken: address, vtoken: address, amount: u256, to: address, sender: address, pool_id: bytes32) rollback
    modifies total_supply[pool_id], liquidity_balances[pool_id][to], pool_validator[pool_id], out, out_b, step
    ensures liquidity_balances[pool_id][to] == old(liquidity_balances[pool_id][to]) + out && total_supply[pool_id] == out_b + out
    ensures pool_validator[pool_id] == old(pool_validator[pool_id]) + amount && step == amount
    ensures out_b == old(total_supply[pool_id]) + MIN_LIQUIDITY when old(pool_user[pool_id]) == 0 && old(pool_validator[pool_id]) == 0
    ensures out_b == old(total_supply[pool_id]) when old(pool_user[pool_id]) >= 1
    ensures out_b == old(total_supply[pool_id]) when old(pool_validator[pool_id]) >= 1
{
    require utoken != vtoken else IdenticalAddresses;
    require amount != 0 else InvalidAmount;
    require usd_ok[utoken] else InvalidCurrency;
    require usd_ok[vtoken] else InvalidCurrency;
    require mint_ut_ok[utoken] else Unreachable;
    require mint_vt_ok[vtoken] else Unreachable;
    let ru = pool_user[pool_id];
    let rv = pool_validator[pool_id];
    let ts = total_supply[pool_id];
    if ru == 0 && rv == 0 {
        require amount / 2 > MIN_LIQUIDITY else InsufficientLiquidity;
        require ts <= max_u256 - MIN_LIQUIDITY else UnderOverflow;
        total_supply[pool_id] = ts + MIN_LIQUIDITY;
        out_b = ts + MIN_LIQUIDITY;
        out = amount / 2 - MIN_LIQUIDITY;
    } else {
        let denom = rv + N * ru / SCALE;
        require denom > 0 else DivisionByZero;
        if ts > 0 {
            require amount <= max_u256 / ts else InvalidSwapCalculation;
        }
        out_b = ts;
        out = amount * ts / denom;
    }
    require out != 0 else InsufficientLiquidity;
    step = amount;
    require amount <= 340282366920938463463374607431768211455 else InvalidAmount;
    require rv + amount <= 340282366920938463463374607431768211455 else InvalidAmount;
    pool_validator[pool_id] = rv + amount;
    require out_b <= max_u256 - out else UnderOverflow;
    total_supply[pool_id] = out_b + out;
    let lb = liquidity_balances[pool_id][to];
    require lb <= max_u256 - out else UnderOverflow;
    liquidity_balances[pool_id][to] = lb + out;
}

op distribute_fees(validator: address, token: address)
    modifies collected_fees[validator][token], step
    ensures collected_fees[validator][token] == 0
    ensures step == old(collected_fees[validator][token]) when old(collected_fees[validator][token]) >= 1
{
    require dist_begin[token] else Unreachable;
    let amount = collected_fees[validator][token];
    if amount > 0 {
        collected_fees[validator][token] = 0;
        step = amount;
    }
}

node checked;
node account hd_a_fm;
node slot validator_tokens = 0 field 12 20 whole;
node slot user_tokens = 1 field 12 20 whole;
node slot collected_fees = 2;
node slot pool_user = 3 field 16 16;
node slot pool_validator = 3 field 0 16;
node slot total_supply = 4;
node slot liquidity_balances = 5;
node ghost out;
node ghost out_b;
node ghost out_addr;
node ghost step;
node input dist_begin host fe_dist_begin metered;
node input pool_id_of;
node revert Unreachable = 0xdead0002;
node input is_tip20 host fe_tip20_in metered;
node input is_usd host fe_usd_in metered;
node input is_coinbase host fe_coinbase_in;
node fork_before pre_t3 = T3;
node revert InvalidToken = 0xc1ab6dc1;
node revert InvalidCurrency = 0xf5993428;
node revert CannotChangeWithinBlock = 0x82946ea1;
node event set_user_token = 0xabc7758d4ca817ce0d125eb731121a1304c36077b791253be835b95472368856 (sender, token) when step 1;
node event set_validator_token = 0x6eb51f8f7e857fb2caf4257da4219a86adeed7128412764e41334968165f5f0c (sender, token);
node abi_group PA_FEE;
node abi m = 0x693f917e returns out word;
node abi n = 0xc9e525df returns out word;
node abi scale = 0xeced5526 returns out word;
node abi min_liquidity = 0x21b77d63 returns out word;
node abi user_token = 0xed498fa8 returns out_addr;
node abi validator_token = 0x6dc54a7a returns out_addr;
node abi collected_fee = 0x4c97f766 returns out word;
node abi pool = 0xb5217bb4 returns out out_b;
node abi get_total_supply = 0xb524abcf returns out word;
node abi liquidity_balance = 0x4fb5bf7f returns out word;
node abi set_user_token = 0xe7897444 caller sender mut;
node abi set_validator_token = 0xb60d2ddb caller sender mut;
node abi distribute_fees = 0xa6c07924 mut;
node hook distribute_fees step host fe_dist_paid;
node emit distribute_fees host fe_dist_send;
node abi get_pool_id = 0x2ef61c21 witness pool_id = pool_id_of host fe_pid_host returns pool_id bytes32;
node abi get_pool = 0x531aa03e witness pool_id = pool_id_of host fe_pid_host returns out out_b;
node input reserved host fe_resv_in metered;
node revert InvalidAmount = 0x2c5211c6;
node revert InsufficientReserves = 0x945e9268;
node revert InsufficientLiquidity = 0xbb55fd27;
node revert UnderOverflow = panic 0x11;
node abi rebalance_swap = 0x1bd94ac7 caller sender witness pool_id = pool_id_of host fe_pid_host mut returns out word;
node emit rebalance_swap host fe_rebal_em;
node input usd_ok host fe_usd_chk metered;
node input sender_ok host fe_sender_in metered;
node revert IdenticalAddresses = 0xbd969eb0;
node abi burn = 0xfa291e53 caller sender witness pool_id = pool_id_of host fe_pid_args mut returns out out_b;
node emit burn host fe_burn_em;
node input mint_ut_ok host fe_mint_ut_in metered;
node input mint_vt_ok host fe_mint_vt_in metered;
node revert DivisionByZero = 0x23d359a3;
node revert InvalidSwapCalculation = 0x337e5a83;
node abi mint = 0xf1aa8cb8 caller sender witness pool_id = pool_id_of host fe_pid_args mut returns out word;
node hook mint step host fe_mint_xfer;
node emit mint host fe_mint_em;
