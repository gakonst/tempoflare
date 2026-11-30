// lang3 mutant of lp_burn.tl: the overflow guard is dropped, so
// liquidity * reserve can exceed u256 (rejected, with a counterexample).
ledger pool;

state reserve: u256;
state supply: u256;
state shares: map[address] u256;

invariant lp: sum(shares) <= supply;

op burn(who: address, liquidity: u256) {
    require liquidity > 0 else InvalidAmount;
    require liquidity <= shares[who] else InsufficientShares;
    require reserve > 0 else EmptyPool;
    let out = liquidity * reserve / supply;
    require out <= reserve else InsufficientReserve;
    shares[who] -= liquidity;
    supply -= liquidity;
    reserve -= out;
}
