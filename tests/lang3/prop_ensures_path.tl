ledger prop_ensures_path;
// Rejected: the else path forgets the increment the clause states.
const U64_MAX: u256 = 18446744073709551615;
state counter: u256;
state flag: bool;

op bump(fast: u64)
    ensures counter > old(counter)
{
    require counter < U64_MAX else Overflow;
    if fast == 1 {
        counter += 1;
    } else {
        flag = true;
    }
}
