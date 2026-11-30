@deterministic;
@span(parent, 32, out, 32) fn vgl_vt_node_propose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 { return vt_node_propose(parent, view, ts_ms, out); }
