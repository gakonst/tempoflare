// tl0c: error 190 line 12.
// many on a linear session token: 190 (it is used exactly once).
session Tx {
    -> Open by t_open;
    Open -> by t_close;
}

fn t_open() -> Open {
    return 1;
}

@mode(t: many) fn t_close(t: Open) -> u64 {
    return 0;
}

fn main() -> u64 {
    let t = t_open();
    return t_close(t);
}
@legacy;
