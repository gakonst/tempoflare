// tl0c: error 190 line 16.
// once on a plain u64 (not a linear session token): 190.
session Tx {
    -> Open by t_open;
    Open -> by t_close;
}

fn t_open() -> Open {
    return 1;
}

fn t_close(t: Open) -> u64 {
    return 0;
}

@mode(n: once) fn f(n: u64) -> u64 {
    return n;
}

fn main() -> u64 {
    return 0;
}
@legacy;
