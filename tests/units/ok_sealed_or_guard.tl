// A sealed value's 0 is ruled out past "if X == 0 || ... { return ...; }"
// (the whole decision was false there, so X != 0) and in that if's else,
// as after a lone "if X == 0 { return ...; }". Runs: exit 0.
sealed Ready = ready_of;
var tab: u64;
var put: u64;
fn ready_of() -> Ready {
    return tab;
}
fn facts_put(r: Ready, b: u64) -> u64 {
    put = put + r + b;
    return 0;
}
fn pub_one(b: u64) -> u64 {
    let r = ready_of();
    if b == 0 || r == 0 {
        return 0;
    }
    return facts_put(r, b);
}
fn pub_else(b: u64) -> u64 {
    let r = ready_of();
    if r == 0 || b == 7 {
        put = put + 1;
    } else {
        facts_put(r, b);
    }
    return 0;
}
fn main() -> u64 {
    tab = 0;
    pub_one(3);
    tab = 2;
    pub_one(3);
    pub_else(1);
    return put - 8;
}
@legacy;
