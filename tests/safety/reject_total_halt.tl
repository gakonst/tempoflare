// A halt is not a proof. A message's declared body length was used as an
// index behind a guard that stopped the process instead of refusing the
// message (reject_total_index.tl's bug, "fixed" with a halt), so a bad
// length still stopped the node. @total means the function cannot stop
// the process: a call of exit or of a function that never returns in it
// is error 224 unless it says why it may (@halts("reason")).
// Expected: tl0c: error 224 line 15 (halt() in a @total function)
const MSG_CAP = 64;
var msg: [u8; MSG_CAP];

@halts("stops the process") fn halt() -> ! { exit(1); return 0; }

@total fn body_last() -> u64 {
    let n = msg[0];
    if n >= MSG_CAP { halt(); } // <- error
    return msg[n];
}

fn main() -> u64 {
    msg[0] = 200;
    return body_last();
}
