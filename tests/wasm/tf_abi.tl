// A core with exactly the host ABI's shape (TEMPOFLARE.md, "The host
// ABI"), for tests/wasm/tf_abi.mjs: tlc build0 wasm-tf turns the
// @import("tf", ...) functions into imports of module tf (their bodies are
// the x86 build's stand-ins and are not emitted), the @export functions
// into exports, and imports the memory as tf.memory. The step: an RPC event
// (kind 4) is stored under key "k" with pg_put, read back with pg_get, and
// answered with one REPLY action holding the bytes reversed; any other kind
// asks for an ALARM at now() + 1 s.
const TF_IN_CAP = 65536;
const TF_OUT_CAP = 65536;
var tf_inb: [u8; TF_IN_CAP];
var tf_outb: [u8; TF_OUT_CAP];
var tf_val: [u8; TF_IN_CAP];
var tf_key: [u8; 8] = "k";
var tf_cfg: u64;
var tf_msg: [u8; 16] = "tf_step";

@import("tf", "log") fn h_log(p: u64, n: u64) -> u64 {
    return 0;
}
@import("tf", "now") fn h_now() -> u64 {
    return 0;
}
@import("tf", "halt") fn h_halt(c: u64) -> u64 {
    exit(c);
    return 0;
}
@import("tf", "pg_get") fn h_get(t: u64, kp: u64, kl: u64, vp: u64, vc: u64) -> u64 {
    return 18446744073709551615;
}
@import("tf", "pg_put") fn h_put(t: u64, kp: u64, kl: u64, vp: u64, vl: u64) -> u64 {
    return 0;
}
@import("tf", "pg_sync") fn h_sync() -> u64 {
    return 0;
}

@export("tf_in") fn x_in() -> u64 {
    return bufaddr(tf_inb);
}
@export("tf_out") fn x_out() -> u64 {
    return bufaddr(tf_outb);
}
@export("tf_init") fn x_init(cfg: u64, n: u64) -> u64 {
    if n > TF_IN_CAP {
        h_halt(3);
    }
    let s = 0;
    let i = 0;
    while i < n fuel TF_IN_CAP {
        s = wadd(wmul(s, 31), tf_inb[i]);
        i = i + 1;
    }
    tf_cfg = s;
    return 0;
}

// The action record [u32 kind][u32 len] at o, then its bytes.
fn rec_head(o: u64, kind: u64, len: u64) -> u64 {
    store32(bufaddr(tf_outb) + o, kind);
    store32(bufaddr(tf_outb) + o + 4, len);
    return o + 8;
}

@export("tf_step") fn x_step(kind: u64, n: u64) -> u64 {
    if n > TF_IN_CAP || n + 8 > TF_OUT_CAP {
        h_halt(4);
    }
    h_log(bufaddr(tf_msg), 7);
    if kind == 4 {
        h_put(1, bufaddr(tf_key), 1, bufaddr(tf_inb), n);
        let m = h_get(1, bufaddr(tf_key), 1, bufaddr(tf_val), TF_IN_CAP);
        if m != n {
            h_halt(5);
        }
        h_sync();
        let o = rec_head(0, 4, n);
        let i = 0;
        while i < n fuel TF_IN_CAP {
            tf_outb[o + i] = tf_val[n - 1 - i];
            i = i + 1;
        }
        return o + n;
    }
    let o = rec_head(0, 5, 8);
    store64(bufaddr(tf_outb) + o, wadd(h_now(), 1000000000));
    return o + 8;
}

fn main() -> u64 {
    return 0;
}
@legacy;
