// drivers/node_build.tl's proposal and summary hooks in the default build
// (scripts/node-build/build.sh; drivers/node_build_pipe.tl with
// PIPE_PROPOSE=1).
@span(parent, 32, out, 32) fn nb_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 { return vt_node_propose(parent, view, ts_ms, out); }
@total fn nb_prop_summary() -> u64 { return 0; }
