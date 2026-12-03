// Non-ok blocks made visible (prefix br_): per verdict field of the
// follower's blk line (hdr= through fin=) the blocks whose value was not ok,
// and a ring of the last BR_N such blocks with the code of every field. A
// core keeps it in its commit record (br_save / br_load, BR_RECN bytes) and
// shows it in tf_status (br_status: bad_fields, bad_last). The planner
// (src-tl/cf/plan.tl dq_blk) and the block ingest (src-tl/cf/ingest.tl)
// both count through it.
//
// A field's code: 0 ok (fin also desc: finalized through a descendant),
// 1 bad, 2 na, 3 anything else. A block enters the ring when any field's
// code is not 0, which is exactly when the core counts it bad.

const BR_N = 8;                        // blocks the ring keeps
const BR_F = 10;                       // fields: hdr body txroot senders exec gas rcpt bloom state fin
const BR_RECN = 216;                   // the record: head (8), counters (8 x BR_F), ring (16 x BR_N)
var br_cnt: [u64; 10];                 // BR_F: blocks with that field not ok
var br_num: [u64; 8];                  // BR_N: the block's number
var br_code: [u64; 8];                 // BR_N: 4 bits a field, field 0 lowest
var br_head: u64;                      // blocks pushed since the record began (next slot: br_head % BR_N)
var br_cur: u64;                       // the codes of the block being read
var br_names: [u8; 54] = "hdr,body,txroot,senders,exec,gas,rcpt,bloom,state,fin,";
var br_vals: [u8; 16] = "ok  bad na  ??? ";
var br_k_fields: [u8; 14] = ",\"bad_fields\":";
var br_k_last: [u8; 12] = ",\"bad_last\":";

@total fn br_reset() -> u64 {
    let i = 0;
    while i < BR_F fuel BR_F {
        br_cnt[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < BR_N fuel BR_N {
        br_num[i] = 0;
        br_code[i] = 0;
        i = i + 1;
    }
    br_head = 0;
    br_cur = 0;
    return 0;
}

// A new blk line: no field read yet.
@total fn br_begin() -> u64 {
    br_cur = 0;
    return 0;
}

// Field f (0 hdr .. 9 fin) of the line, its value's first two characters
// c0 c1: its code (returned) into br_cur and, when not ok, its counter.
@total fn br_field(f: u64, c0: u64, c1: u64) -> u64 {
    if f >= BR_F {
        return 0;
    }
    let c = 3;
    if c0 == 'o' && c1 == 'k' {
        c = 0;
    } else if f == 9 && c0 == 'd' && c1 == 'e' {
        c = 0;
    } else if c0 == 'b' && c1 == 'a' {
        c = 1;
    } else if c0 == 'n' && c1 == 'a' {
        c = 2;
    }
    if c != 0 {
        br_cur = br_cur | (c << (4 * f));
        br_cnt[f] = wadd(br_cnt[f], 1);
    }
    return c;
}

// The line read: block num into the ring when any field was not ok.
@total fn br_end(num: u64) -> u64 {
    if br_cur == 0 {
        return 0;
    }
    let s = br_head % BR_N;
    br_num[s] = num;
    br_code[s] = br_cur;
    br_head = wadd(br_head, 1);
    br_cur = 0;
    return 1;
}

// The record's BR_RECN bytes at p.
@total @span(p, 216) fn br_save(p: u64) -> u64 {
    tf_put_le64(p, br_head);
    let i = 0;
    while i < BR_F fuel BR_F {
        tf_put_le64(p + 8 + 8 * i, br_cnt[i]);
        i = i + 1;
    }
    i = 0;
    while i < BR_N fuel BR_N {
        tf_put_le64(p + 88 + 16 * i, br_num[i]);
        tf_put_le64(p + 96 + 16 * i, br_code[i]);
        i = i + 1;
    }
    return 0;
}

@total @span(p, 216) fn br_load(p: u64) -> u64 {
    br_head = tf_le64(p);
    let i = 0;
    while i < BR_F fuel BR_F {
        br_cnt[i] = tf_le64(p + 8 + 8 * i);
        i = i + 1;
    }
    i = 0;
    while i < BR_N fuel BR_N {
        br_num[i] = tf_le64(p + 88 + 16 * i);
        br_code[i] = tf_le64(p + 96 + 16 * i);
        i = i + 1;
    }
    br_cur = 0;
    return 0;
}

// Field f's name into the record being written (no quotes).
@total fn br_name(f: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 54 && n < f fuel 54 {
        if br_names[i] == ',' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 54 && br_names[i] != ',' fuel 54 {
        tf_rec_u8(br_names[i]);
        i = i + 1;
    }
    return 0;
}

// tf_status's fields, appended to the open REPLY record:
//   ,"bad_fields":{"hdr":0,...,"fin":0},"bad_last":[{"n":<number>,"f":"state=na fin=bad"},...]
// bad_last newest first, at most BR_N.
@total fn br_status() -> u64 {
    let i = 0;
    while i < 14 fuel 14 {
        tf_rec_u8(br_k_fields[i]);
        i = i + 1;
    }
    tf_rec_u8('{');
    let f = 0;
    while f < BR_F fuel BR_F {
        if f > 0 {
            tf_rec_u8(',');
        }
        tf_rec_u8(34);
        br_name(f);
        tf_rec_u8(34);
        tf_rec_u8(':');
        tf_rec_dec(br_cnt[f]);
        f = f + 1;
    }
    tf_rec_u8('}');
    i = 0;
    while i < 12 fuel 12 {
        tf_rec_u8(br_k_last[i]);
        i = i + 1;
    }
    tf_rec_u8('[');
    let n = br_head;
    if n > BR_N {
        n = BR_N;
    }
    let k = 0;
    while k < n && k < BR_N fuel BR_N {
        let s = wsub(wsub(br_head, 1), k) % BR_N;
        if k > 0 {
            tf_rec_u8(',');
        }
        tf_rec_u8('{');
        tf_rec_u8(34);
        tf_rec_u8('n');
        tf_rec_u8(34);
        tf_rec_u8(':');
        tf_rec_dec(br_num[s]);
        tf_rec_u8(',');
        tf_rec_u8(34);
        tf_rec_u8('f');
        tf_rec_u8(34);
        tf_rec_u8(':');
        tf_rec_u8(34);
        let first = 1;
        f = 0;
        while f < BR_F fuel BR_F {
            let c = (br_code[s] >> (4 * f)) & 3;
            if c != 0 {
                if first == 0 {
                    tf_rec_u8(' ');
                }
                first = 0;
                br_name(f);
                tf_rec_u8('=');
                let v = 0;
                while v < 4 && br_vals[4 * c + v] != ' ' fuel 4 {
                    tf_rec_u8(br_vals[4 * c + v]);
                    v = v + 1;
                }
            }
            f = f + 1;
        }
        tf_rec_u8(34);
        tf_rec_u8('}');
        k = k + 1;
    }
    return tf_rec_u8(']');
}
