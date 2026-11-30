// tl0c: error 210 line 21.
// A loop with no counted conjunct runs until its condition fails, within
// its fuel: its parameter, which the condition reads, is a sink parameter
// (a @trusted function, where the fuel running out is no unproven site),
// and a value from input passed to it is 210 at the call.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the loop's fuel") fn t_halve(x0: u64) -> u64 {
    let x = x0;
    let s = 0;
    while x != 0 fuel 1099511627776 {
        x = x >> 1;
        s = s | 1;
    }
    return s;
}

fn main() -> u64 {
    return t_halve(rd_len()) & 0;
}
