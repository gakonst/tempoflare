// aara: a sized list parameter (list[T; <= N]) and two loops over it, a
// branch and a log per element. The bound is per resource and linear in
// |xs|: each loop's body cost per element (P_xs sums the loops), the
// worst branch, the require and the plain event. Its clause states the
// inferred bound exactly; tlc check accepts it.
ledger aara_list;

state total: u256;
state member: map[address] bool;
state weight: map[address] u256;
state pair: map[address][address] u256;
extern blocked: map[address] bool;

op add_all(admin: address, xs: list[address; <= 256], w: u256) rollback
    cost (sload 2 + 2 * len(xs), sstore 1 + 3 * len(xs), keccak 2 + 6 * len(xs), log 1 + len(xs), ops 3 + 5 * len(xs)) {
    for x in xs {
        require !blocked[x] else Blocked;
    }
    if w <= total {
        total = total - w;
    } else {
        pair[admin][admin] = w;
    }
    for x in xs {
        require weight[x] <= 1000 else Heavy;
        member[x] = true;
        weight[x] += 1;
        pair[admin][x] = w;
    }
}

node event add_all = 0x01 (admin) w;
node event add_all = 0x02 (admin, xs) 1 each xs;
