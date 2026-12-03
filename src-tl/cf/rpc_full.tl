// The full-state core's RPC hook (scripts/cf-full-core.sh, CF_RPC with
// CF_NODE_RPC=1): every method nobody before it answered goes to
// tempolang's node RPC (src-tl/cf/rpc.tl tfr_rpc), which replies in the step.

fn rpc_full(len: u64) -> u64 {
    return tfr_rpc(len);
}
