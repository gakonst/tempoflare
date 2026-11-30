// Runs: exit 0
// Linearity: once is a session token (tl0c/session.tl checks it is used
// exactly once on every path); the mode states it at the signature.
session Tx {
    -> Open by t_open;
    Open -> by t_close;
}

fn t_open() -> Open {
    return 1;
}

@mode(t: once) fn t_close(t: Open) -> u64 {
    return 0;
}

fn main() -> u64 {
    let t = t_open();
    return t_close(t);
}
@legacy;
