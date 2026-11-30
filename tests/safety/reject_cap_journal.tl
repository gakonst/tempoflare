// Past bug: the per-block journal's capacity check halted the node. At 400
// tx/s a block's journal passed tl-store's 524,288 records and st_jrec's
// exit(82) killed every tl validator at once (fixed at runtime by raising
// the caps). A validator's journal is declared full: the insert's caller
// must handle a full journal (shed the transaction), so an insert that
// halts instead, from a function whose result can be ignored, is refused.
// Expected: tl0c: error 74 line 18 (policy full: st_jrec is not @must)
const J_CAP = 4;
const CAP_FULL = 18446744073709551615;
var st_j: [u64; J_CAP];
@capacity(J_CAP, full) var st_jn: u64;

fn st_jrec(v: u64) -> u64 {
    if st_jn == J_CAP {
        exit(82);
    }
    st_j[st_jn] = v;
    st_jn = st_jn + 1; // <- error
    return 0;
}

fn main() -> u64 {
    let i = 0;
    while i < 3 fuel 3 {
        st_jrec(i);
        i = i + 1;
    }
    return st_jn;
}

@legacy;
