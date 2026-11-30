// Not a real ledger: a program that exercises every construct the x86-64
// backend emits (every comparison, else-if, conjunctions, lets, address
// atoms, map[address][address] aliasing, big immediates) for the
// differential test in tests/native_cover.rs.

ledger cover;

state bal: map[address] u256;
state grid: map[address][address] u256;
state total: u256;
state hi: u256;
state lo: u256;
state count: u256;

invariant order: lo <= hi;
invariant hi_cap: hi <= max_u128;
invariant total_cap: total <= max_u128;
invariant count_cap: count <= max_u128;
invariant conserve: sum(bal) == total;

op deposit(to: address, amount: u256) {
    require amount <= max_u128 - total else TooMuch;
    total += amount;
    bal[to] += amount;
}

op withdraw(from: address, amount: u256) {
    require amount <= bal[from] else Short;
    bal[from] -= amount;
    total -= amount;
}

op shuffle(a: address, b: address, c: address, amount: u256) {
    require amount <= bal[a] else Short;
    require a != c else SameAC;
    let before = bal[b];
    if a == b {
        grid[a][c] = before + 1;
    } else if amount > 1000 && bal[b] < 5000 {
        bal[a] -= amount;
        bal[b] += amount;
    } else {
        bal[a] -= amount;
        bal[c] += amount;
    }
}

op bump(x: u256, y: u256) {
    require x >= lo else Low;
    require x <= hi else High;
    require 0 < y else Zero;
    require y < 100 else Big;
    require y != 7 else Seven;
    require count < max_u128 else Full;
    if x == hi {
        count = count + 1;
    }
    if x != lo {
        lo = x;
    } else {
        count = count + 0;
    }
}

op set_range(l: u256, h: u256) {
    require l <= h else Inverted;
    require h <= max_u128 else High;
    require l == l && h >= l else Never;
    lo = l;
    hi = h;
}

op grid_add(p: address, q: address, v: u256) {
    require v < 1000 else Big;
    require grid[p][q] <= 1000000 && grid[q][p] <= 1000000 else Full;
    grid[p][q] += v;
    grid[q][p] += v;
    let s = grid[p][q] + grid[q][p];
    if s >= 2000000 {
        count = 0;
    } else if s > 1000 && p == q {
        grid[p][p] = s - 1000;
    } else if p != q && 500 > s {
        grid[p][q] = 340282366920938463463374607431768211455 - 340282366920938463463374607431768211455 + s;
    }
}
