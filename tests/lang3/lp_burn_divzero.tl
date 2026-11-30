// lang3 mutant of lp_burn.tl: without the lp invariant nothing ties supply
// to the shares, so supply may be zero (division_by_zero, supply = 0).
ledger pool;

state reserve: u256;
state supply: u256;
state shares: map[address] u256;

op burn(who: address, liquidity: u256) {
    require liquidity > 0 else InvalidAmount;
    require liquidity <= shares[who] else InsufficientShares;
    require reserve > 0 else EmptyPool;
    require liquidity <= max_u256 / reserve else Overflow;
    let out = liquidity * reserve / supply;
    require out <= reserve else InsufficientReserve;
    shares[who] -= liquidity;
    reserve -= out;
}
