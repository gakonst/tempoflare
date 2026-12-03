// The Chain DO core's imports and exports (tlc build0 wasm-tf): the host
// ABI's functions of module "tf" (README.md) and the four exports the host
// calls, as src-tl/cf/imports_wasm.tl for the toy, without its main: the
// follower (drivers/node_follow.tl) has one, which a wasm-tf module never
// runs. Bodies of imports are not emitted.

@import("tf", "now") @total fn tf_now() -> u64 {
    return 0;
}

@import("tf", "rand") @total @span(p, n) fn tf_rand(p: u64, n: u64) -> u64 {
    return 0;
}

@import("tf", "log") @total @span(p, n) fn tf_log(p: u64, n: u64) -> u64 {
    return 0;
}

@import("tf", "halt") @total fn tf_halt(code: u64) -> u64 {
    return 0;
}

@import("tf", "pg_get") @total @span(kp, kl, vp, vc) fn pg_get(t: u64, kp: u64, kl: u64, vp: u64, vc: u64) -> u64 {
    return TF_NONE;
}

@import("tf", "pg_put") @total @span(kp, kl, vp, vl) fn pg_put(t: u64, kp: u64, kl: u64, vp: u64, vl: u64) -> u64 {
    return 0;
}

@import("tf", "pg_del") @total @span(kp, kl) fn pg_del(t: u64, kp: u64, kl: u64) -> u64 {
    return 0;
}

@import("tf", "pg_sync") @total fn pg_sync() -> u64 {
    return 0;
}

@export("tf_in") fn tfx_in() -> u64 {
    return tf_in();
}

@export("tf_out") fn tfx_out() -> u64 {
    return tf_out();
}

@export("tf_init") fn tfx_init(p: u64, n: u64) -> u64 {
    return tfs_init(p, n);
}

@export("tf_step") fn tfx_step(k: u64, n: u64) -> u64 {
    return tfs_step(k, n);
}
