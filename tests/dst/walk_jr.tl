// A walk ended by its body at a fixed count (the DST's lines in
// src-tl/tests/dst.run): interp.tl reverts a walk that would start a link
// with IT_WALK_JR (16,384) writes journalled in the op, and the DST's
// module host ends the module's walk at the same point. Each link writes
// twice (cnt and link_next) until cnt reaches the op's count, then once:
// with w writes before the walk and count c the op journals w + 2k writes
// before link k (k <= c), so it reverts exactly when w + 2c >= 16384.
// run1 (w 1, c 8191: 16,383) is ok; run2 (w 2, c 8191: 16,384) reverts;
// a host limit one lower or one higher makes them disagree.
ledger walk_jr;

state cnt: u256;
state other: u256;
state link_next: u128;
state head: u128;

op set_head(h: u128) {
    head = h;
}

op run1() {
    cnt = 0;
    walk v from head next link_next {
        if cnt < 8191 {
            cnt += 1;
            link_next = v;
        } else {
            link_next = 0;
        }
    }
}

op run2() {
    cnt = 0;
    other = 1;
    walk v from head next link_next {
        if cnt < 8191 {
            cnt += 1;
            link_next = v;
        } else {
            link_next = 0;
        }
    }
}
