// A stand-in for the host's imports (src-tl/cf/abi.tl's world tf), so
// tests/cf/run.sh can build and check the core alone: abi.tl, toy.tl and
// this file, without rt.tl, sys.tl or the sim. It is what the wasm build
// list replaces with the imports of module "tf". main runs one init and
// one TICK so the build has a root; it is never part of a node.

@total fn tf_now() -> u64 {
    return 0;
}

@total @span(p, n) fn tf_rand(p: u64, n: u64) -> u64 {
    return 0;
}

@total @span(p, n) fn tf_log(p: u64, n: u64) -> u64 {
    return 0;
}

@total fn tf_halt(code: u64) -> u64 {
    return 0;
}

@total @span(kp, kl, vp, vc) fn pg_get(t: u64, kp: u64, kl: u64, vp: u64, vc: u64) -> u64 {
    return TF_NONE;
}

@total @span(kp, kl, vp, vl) fn pg_put(t: u64, kp: u64, kl: u64, vp: u64, vl: u64) -> u64 {
    return 0;
}

@total @span(kp, kl) fn pg_del(t: u64, kp: u64, kl: u64) -> u64 {
    return 0;
}

@total fn pg_sync() -> u64 {
    return 0;
}

fn main() -> u64 {
    if tf_init(tf_in(), 0) != 0 {
        return 1;
    }
    tf_in_set_le64(0, 0);
    let n = tf_step(TF_EV_TICK, 8);
    if tf_acts_count(n) != 1 {
        return 2;
    }
    return 0;
}

@deterministic;
