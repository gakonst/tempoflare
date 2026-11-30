// Runs: exit 0. Flow shapes a session token survives: else-if chains,
// early returns, loops that open and end a token per iteration, continue,
// a token reassigned after it was consumed, a use, request/response
// pairing (every Sent request gets exactly one response), and a call that
// never returns (die: its body starts with exit) ending a path, and a start
// that cannot fail (jr_open: its one return gives 1) needing no check, and
// a session declared in two pieces (the second adds jr_peek).
session Req {
    -> Sent by rq_send;
    Sent -> by rq_recv;
    Sent -> by rq_cancel;
    Sent: rq_id;
}
var rq_ids: [u64; 128];
var inflight: u64;
var got: u64;
fn rq_send(id: u64) -> Sent {
    if id == 0 {
        return 0;
    }
    inflight = inflight + 1;
    rq_ids[id] = id;
    return id;
}
fn rq_id(s: Sent) -> u64 {
    return rq_ids[s];
}
fn rq_recv(s: Sent) -> u64 {
    inflight = inflight - 1;
    got = got + rq_id(s);
    return 0;
}
fn rq_cancel(s: Sent) -> u64 {
    inflight = inflight - 1;
    return 0;
}
fn branchy(k: u64) -> u64 {
    let s = rq_send(k);
    if s == 0 {
        return 1;
    }
    if k == 1 {
        rq_recv(s);
    } else if k == 2 {
        rq_cancel(s);
    } else {
        if rq_id(s) > 10 {
            rq_cancel(s);
            return 2;
        }
        rq_recv(s);
    }
    return 0;
}
fn loopy(n: u64) -> u64 {
    let i = 0;
    let s = rq_send(100);
    if s != 0 {
        rq_recv(s);
    }
    while i < n fuel 8 {
        i = i + 1;
        let t = rq_send(i);
        if t == 0 {
            continue;
        }
        if i == 3 {
            rq_cancel(t);
            continue;
        }
        rq_recv(t);
    }
    s = rq_send(7);
    if s != 0 {
        rq_recv(s);
    }
    return 0;
}
session Jr {
    -> Open by jr_open;
    Open -> by jr_close;
}
var jr_depth: u64;
fn jr_open() -> Open {
    jr_depth = jr_depth + 1;
    return 1;
}
fn jr_close(j: Open, v: u64) -> u64 {
    jr_depth = jr_depth - 1;
    return v;
}
session Jr {
    Open: jr_peek;
}
fn jr_peek(j: Open) -> u64 {
    return jr_depth;
}
fn journaled(k: u64) -> u64 {
    let j = jr_open();
    if jr_peek(j) == 0 {
        return jr_close(j, 2);
    }
    if k > 3 {
        return jr_close(j, 1);
    }
    return jr_close(j, 0);
}
fn die(code: u64) -> u64 {
    exit(code);
    return 0;
}
fn fatal_path(k: u64) -> u64 {
    let s = rq_send(k);
    if s == 0 {
        return 1;
    }
    if k > 1000 {
        die(9);
        return 0;
    }
    rq_recv(s);
    return 0;
}
fn handoff(k: u64) -> Sent {
    let s = rq_send(k);
    if s == 0 {
        return s;
    }
    let s2 = s;
    return s2;
}
fn main() -> u64 {
    if branchy(1) + branchy(2) + branchy(5) + branchy(20) != 2 {
        return 1;
    }
    loopy(4);
    if journaled(5) + journaled(1) != 1 || jr_depth != 0 {
        return 4;
    }
    fatal_path(3);
    let h = handoff(9);
    if h != 0 {
        rq_recv(h);
    }
    if inflight != 0 {
        return 2;
    }
    if got != 1 + 5 + 100 + 1 + 2 + 4 + 7 + 3 + 9 {
        return 3;
    }
    return 0;
}
@legacy;
