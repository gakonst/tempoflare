// A connection's handshake parked between polls (as net/dpeers.tl's
// session DwPeer): a peek gives a state's token only while the slot is in
// it, each step takes the token of the state it leaves, and a frame is
// sealed only through the frame effect, granted to the steps and to the
// live sender, whose HsUp is 0 unless the slot is live.
session Hs {
    -> HsFree by hs_free_of;
    -> HsAckW by hs_ackw_of;
    -> HsHelloW by hs_hellow_of;
    -> HsUp by hs_up_of;
    HsFree -> by hs_go_dial;
    HsAckW -> by hs_go_hello;
    HsHelloW -> by hs_go_live;
    HsAckW -> by hs_end_ackw;
    HsHelloW -> by hs_end_hellow;
    HsUp: hs_send_eth;
    parks st;
}
const N = 4;
var st: [u64; N];
var sent: u64;
fn hs_is(i: u64, c: u64) -> u64 {
    if i < N && st[i] == c {
        return i + 1;
    }
    return 0;
}
fn hs_free_of(i: u64) -> HsFree {
    return hs_is(i, 0);
}
fn hs_ackw_of(i: u64) -> HsAckW {
    return hs_is(i, 2);
}
fn hs_hellow_of(i: u64) -> HsHelloW {
    return hs_is(i, 4);
}
fn hs_up_of(i: u64) -> HsUp {
    return hs_is(i, 6);
}
fn hs_go_dial(t: HsFree) -> u64 {
    st[t - 1] = 2;
    return 0;
}
@effect(frame) fn hs_frame(i: u64, id: u64) -> u64 {
    sent = sent + id;
    return 0;
}
@grant(frame) fn hs_go_hello(t: HsAckW) -> u64 {
    hs_frame(t - 1, 0);
    st[t - 1] = 4;
    return 0;
}
fn hs_go_live(t: HsHelloW) -> u64 {
    st[t - 1] = 6;
    return 0;
}
fn hs_end_ackw(t: HsAckW) -> u64 {
    st[t - 1] = 0;
    return 0;
}
fn hs_end_hellow(t: HsHelloW) -> u64 {
    st[t - 1] = 0;
    return 0;
}
@grant(frame) fn hs_send_eth(u: HsUp, id: u64) -> u64 {
    if u == 0 {
        return 0;
    }
    return hs_frame(u - 1, id);
}
fn step(i: u64, ok: u64) -> u64 {
    let a = hs_ackw_of(i);
    if a != 0 {
        if ok == 0 {
            hs_end_ackw(a);
            return 1;
        }
        hs_go_hello(a);
        return 0;
    }
    let h = hs_hellow_of(i);
    if h != 0 {
        hs_go_live(h);
        return 0;
    }
    hs_send_eth(hs_up_of(i), 16);
    return 0;
}
fn main() -> u64 {
    let f = hs_free_of(1);
    if f != 0 {
        hs_go_dial(f);
    }
    step(1, 1);
    step(1, 1);
    step(1, 1);
    if sent != 16 {
        exit(2);
    }
    exit(0);
    return 0;
}
@legacy;
