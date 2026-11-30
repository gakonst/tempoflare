// tl0c: error 111 line 13. A header's seconds compared with a parent's
// milliseconds (node/import.tl keeps both).
unit Timestamp;
unit Millis;
fn imp_ms(secs: Timestamp, part: u64) -> Millis {
    let s: u64 = secs;
    return s * 1000 + part;
}
fn main() -> u64 {
    let late = 5 > imp_ms(4, 1);
    let p: Millis = imp_ms(4, 1);
    let s: Timestamp = 4;
    return s <= p;
}
@legacy;
