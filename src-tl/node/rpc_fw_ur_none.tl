// rpc_fw_ur_none.tl: store/uring.tl's socket batches for a build without
// the store's ring (node/rpc_files.sh: a full-state build): no ring, so a
// front worker reads and sends with one syscall per connection
// (node/rpc_fw.tl fw_read, fw_send).
@deterministic;

const UR_OP_SEND = 26;
const UR_OP_RECV = 27;
var ur_sk_ud: [u64; 256];
var ur_sk_res: [u64; 256];
fn ur_on() -> u64 { return 0; }
@span(key, klen) fn ur_env_zero(key: u64, klen: u64) -> u64 { return 1; }
fn ur_sk_room() -> u64 { return 0; }
@span(p, n) fn ur_sk_push(op: u64, fd: u64, p: u64, n: u64, ud: u64) -> ! { exit(77); return 0; }
fn ur_sk_run() -> u64 { return 0; }
