// lang3: an LP burn's pro-rata payout liquidity * reserve / supply, as
// checked_mul then checked_div. The overflow check is the reference's own:
// liquidity <= max_u256 / reserve (a quotient guard: x <= floor(C / y)
// gives x * y <= C), and supply >= liquidity > 0 makes the divisor nonzero.
ledger pool;

state reserve: u256;
state supply: u256;
state shares: map[address] u256;

invariant lp: sum(shares) <= supply;

op burn(who: address, liquidity: u256) {
    require liquidity > 0 else InvalidAmount;
    require liquidity <= shares[who] else InsufficientShares;
    require reserve > 0 else EmptyPool;
    require liquidity <= max_u256 / reserve else Overflow;
    let out = liquidity * reserve / supply;
    require out <= reserve else InsufficientReserve;
    shares[who] -= liquidity;
    supply -= liquidity;
    reserve -= out;
}
