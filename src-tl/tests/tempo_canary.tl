// @test_only
// tempo_canary.tl: exec/tempo.tl's write-back canary, in place of
// exec/tempo_canary_none.tl in the node test builds (CANARIES=1,
// node/sources.sh). Never linked into a node: the first line marks it
// test-only (scripts/testonly.sh).
//   TL_WBCANARY=K  (K not 0) the first flush with a changed entry leaves
//                  that entry out (its old value kept), once a process
// Each process reads it once, at its first flush (node/import.tl imp_env).
@trusted("test-only canary: a changed entry the write-back's flush leaves out");

var tct_k: [u8; 16] = "TL_WBCANARY=";
var tct_cn: u64;          // 0 not read, 1 armed, 2 spent, 3 off

fn tct_load() -> u64 {
    if tct_cn == 0 {
        tct_cn = 3;
        if imp_env(bufaddr(tct_k), 12, 0) != 0 {
            tct_cn = 1;
        }
    }
    return 0;
}

// the canary's state as tests/node/builder_writeback/observe.tl prints it:
// 0 off, 1 armed, 2 spent
fn tct_wb_state() -> u64 {
    tct_load();
    if tct_cn == 3 {
        return 0;
    }
    return tct_cn;
}

fn tct_wb_flush() -> u64 {
    tct_load();
    if tct_cn != 1 {
        return 0;
    }
    let q = 0;
    let nb = tp_ben;
    if nb > SX_MAXS {
        rt_fatal(99); return 0;
    }
    let found = 0;
    while q < nb && found == 0 fuel 524288 {
        let e = span_ld64(tp_beg(), SX_MAXS, q);
        if e >= SX_MAXS {
            rt_fatal(99); return 0;
        }
        if w_eq(sx_ent(e) + 40, tp_beo + 32 * e) == 0 {
            w_copy(tp_beo + 32 * e, sx_ent(e) + 40);
            tct_cn = 2;
            found = 1;
        }
        q = q + 1;
    }
    return 0;
}
