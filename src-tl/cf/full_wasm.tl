// The full-state core's imports and exports (scripts/cf-full-core.sh):
// cf/follow_wasm.tl's, with tf_init and tf_step reaching
// cf/step_full.tl (cff_init, cff_step), since cf/state_cf.tl's cf_init
// is the store's, and the page imports named tfh_pg_* (cf/pg_defer.tl's
// write-back layer defines pg_* over them). Bodies of imports are not
// emitted.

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

@import("tf", "pg_get") @total @span(kp, kl, vp, vc) fn tfh_pg_get(t: u64, kp: u64, kl: u64, vp: u64, vc: u64) -> u64 {
    return TF_NONE;
}

@import("tf", "pg_put") @total @span(kp, kl, vp, vl) fn tfh_pg_put(t: u64, kp: u64, kl: u64, vp: u64, vl: u64) -> u64 {
    return 0;
}

@import("tf", "pg_del") @total @span(kp, kl) fn tfh_pg_del(t: u64, kp: u64, kl: u64) -> u64 {
    return 0;
}

@import("tf", "pg_sync") @total fn tfh_pg_sync() -> u64 {
    return 0;
}

// The ordered read (src-tl/cf/hist.tl): in table t, among keys whose first
// pl bytes are the key's, the greatest key <= the key (dir 0) or the least
// key > it (dir 1), written to op as u32 key length, key, value (at most oc
// bytes); its length, or TF_NONE when there is none.
@import("tf", "pg_seek") @total @span(kp, kl, op, oc) fn tfh_pg_seek(t: u64, kp: u64, kl: u64, pl: u64, dir: u64, op: u64, oc: u64) -> u64 {
    return TF_NONE;
}

@export("tf_in") fn tfx_in() -> u64 {
    return tf_in();
}

@export("tf_out") fn tfx_out() -> u64 {
    return tf_out();
}

@export("tf_init") fn tfx_init(p: u64, n: u64) -> u64 {
    return cff_init(p, n);
}

@export("tf_step") fn tfx_step(k: u64, n: u64) -> u64 {
    return cff_step(k, n);
}
