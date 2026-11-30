ledger prop_read;
// Accepted: read(x) in an ensures goal is 1 when the path read cell x
// (every atom of a require or if condition, a let's or assignment's
// right side and keys, the cell of += and -=), the reads the cost bound
// counts: a spec states the reads the reference charges gas for. An if's
// && stops at the first comparison that fails, so its else path has read
// only up to that one (prop_read_short.tl).
const U64_MAX: u256 = 18446744073709551615;
const FIRST: u64 = 2;
state counter: u256;
state kind: map[u64] u256;
state owner: map[u64] address;
state link: map[u64] u256;
state out: u256;
extern gate: bool;

// The counter is read whenever the record is empty, builtins too.
op check_id(sender: address, id: u64)
    modifies out
    ensures read(counter) when !gate && kind[id] == 0
    ensures read(kind[id]) when !gate
    ensures read(owner[id])
    ensures !read(out)
{
    if !gate && kind[id] == 0 {
        if id >= counter {
            require id < FIRST else NotFound;
        }
    }
    require owner[id] == sender else Unauthorized;
    out = 1;
}

// A cell read through another cell's value (a node key), and += reads.
op follow(id: u64)
    modifies out
    ensures read(kind[link[id]]) && read(link[id]) && read(out)
{
    require link[id] <= U64_MAX else BadLink;
    let v = kind[link[id]];
    require out < U64_MAX else Overflow;
    out += 1;
}
