ledger prop_read_skip;
// Rejected: builtin ids (below FIRST) skip the counter read the clause
// states for every empty record (the #670 class).
const FIRST: u64 = 2;
state counter: u256;
state kind: map[u64] u256;
state owner: map[u64] address;
extern gate: bool;

op check_id(sender: address, id: u64)
    ensures read(counter) when !gate && kind[id] == 0
{
    if !gate && kind[id] == 0 && id >= FIRST {
        require id < counter else NotFound;
    }
    require owner[id] == sender else Unauthorized;
}
