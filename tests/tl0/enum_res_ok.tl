// expect: exit 6
// Error results handled on every path compile: an else, a branch that
// leaves (return, break, a call that never returns), the negative test, a
// bound result, and the counted escape @ignore("why") for an intended
// ignore. Enums whose first variant is not Ok are not error results.
enum IfRes { Ok, Unavailable, Invalid, }
enum MpState { Free, New, Ok, }
var g: u64;
var st: MpState;
fn f(x: u64) -> IfRes {
    if x == 0 {
        return IfRes.Invalid;
    }
    g = x;
    return IfRes.Ok;
}
fn mp(x: u64) -> MpState {
    st = MpState.New;
    return MpState.Ok;
}
fn die() -> ! {
    exit(3);
}
fn a(x: u64) -> u64 {
    if f(x) == IfRes.Ok {
        g = 2;
    } else {
        return 1;
    }
    if x == 9 {
        return 2;
    } else if f(x) == IfRes.Ok {
        return 0;
    }
    return 1;
}
fn b(x: u64) -> u64 {
    if f(x) != IfRes.Ok {
        return 1;
    }
    let r = f(x);
    if r == IfRes.Ok {
        g = 3;
    }
    let i = 0;
    while i < 3 fuel 3 {
        i = i + 1;
        if f(x) == IfRes.Ok {
            break;
        }
    }
    if f(x) == IfRes.Ok && x == 0 {
        die();
    }
    return 0;
}
fn main() -> u64 {
    @ignore("a test of the escape on a dropped result")
    f(0);
    mp(1);
    if a(1) != 0 || b(4) != 0 {
        return 9;
    }
    @ignore("a test of the escape on a positive test")
    if f(6) == IfRes.Ok {
        st = MpState.Free;
    }
    return g;
}
