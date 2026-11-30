ledger prop_read_short;
// Rejected: && short-circuits, so when gate holds kind[id] is never read
// (the #674 class: a read the reference does on a path the spec skips).
state counter: u256;
state kind: map[u64] u256;
extern gate: bool;

op check_id(id: u64)
    ensures read(kind[id])
{
    if !gate && kind[id] == 0 {
        require id < counter else NotFound;
    }
}
