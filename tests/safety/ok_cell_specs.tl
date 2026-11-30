// Cells and their writers (tl0c/specs.tl): every function that stores a
// @cell global, calls a @cell primitive or is one states its effect on the
// cell in an @ensures (proven at each return, 130) or carries a counted
// @unspecced("why"). bump's clause names nonce; mint_one is a supply
// primitive whose cell is named total, so it states total's change and
// mint, its caller, the bound it leaves; seed is the escape; get only
// reads the cell and owes nothing.
// Runs: exit 0
@cell(nonce) var nonce: u64;
var total: u64;

@ensures(nonce == old(nonce) + 1)
fn bump() -> u64 {
    if nonce >= 1000 {
        exit(3);
    }
    nonce = nonce + 1;
    return 0;
}

@cell(supply, total) @ensures(total == old(total) + 1 && total <= 1000)
fn mint_one() -> u64 {
    if total >= 1000 {
        exit(4);
    }
    total = total + 1;
    return 0;
}

@ensures(total <= 1000)
fn mint() -> u64 {
    mint_one();
    return 0;
}

@unspecced("test setup: the genesis nonce")
fn seed() -> u64 {
    nonce = 7;
    return 0;
}

fn get() -> u64 {
    return nonce;
}

fn main() -> u64 {
    seed();
    bump();
    mint();
    if get() != 8 {
        return 1;
    }
    return 0;
}
