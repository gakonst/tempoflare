// cf/rpc_none.tl: the full-state core's JSON-RPC hook when none is
// linked (scripts/cf-full-core.sh CF_RPC): every method the core and the
// ingest did not answer is "method not found". Lane D's file defines
// rpc_full over the store's reads (cf/store.tl cs_account, cs_sload,
// cs_code, cs_head_num).

var rpn_k_method: [u8; 6] = "method";
var rpn_r_head: [u8; 22] = "{\"jsonrpc\":\"2.0\",\"id\":";
var rpn_r_err: [u8; 54] = ",\"error\":{\"code\":-32601,\"message\":\"method not found\"}}";

fn rpc_full(len: u64) -> u64 {
    cj_set(len);
    let root = cj_ws(0);
    let id = cj_get(root, bufaddr(cj_k_id), 2);
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 0;
    }
    tf_rec_mem(bufaddr(rpn_r_head), 22);
    if id == TF_NONE {
        tf_rec_dec(0);
    } else {
        let e = cj_skip(id);
        if e > id {
            tf_rec_in(id, e - id);
        }
    }
    tf_rec_mem(bufaddr(rpn_r_err), 54);
    return tf_rec_close();
}
