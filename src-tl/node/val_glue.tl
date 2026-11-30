// The full-state node under drivers/sx_validator.tl (node lane): replaces
// consensus/hooks_stub.tl so the validator's votes depend on its own
// execution (scripts/node-devnet/build-validator.sh links it after
// node/voter.tl and node/propose.tl, whose hooks are renamed vt_node_*).
//
// Start (node_start, before the voter): reads the node input on stdin,
// in node/genesis.sh's format (plus "H <port> [<ring bytes>] [<a.b.c.d>]": serve the follower's
// JSON-RPC on 127.0.0.1:port (or the address given, 0.0.0.0 for every
// interface; ring 0 keeps the default), node/val_rpc.tl, whose eth_sendRawTransaction
// feeds the mempool; prints "node: rpc <port> ok|fail"; and the harness lines of
// node/val_harness.tl: "J <port>" a second RPC port (HTTP and WebSocket, as
// --ws.port), "Q <secret> <amount> <token>..." the tempo_fundAddress faucet,
// "X <a.b.c.d>:<port>" and "Y <a.b.c.d>:<port>" Prometheus metrics, as
// --metrics and --consensus.metrics-address): C <chain id>, B 0 <hash> 0, the genesis
// alloc as A/S lines (the full state), R <block 0>, which anchors the node
// (vt_anchor) and becomes the voter's genesis digest; then, to catch up a
// running chain, fetch.sh lines (B/R, no prestate) of finalized blocks
// 1..N, each applied with node_block + node_finalized (no certificate:
// they come from the operator's RPC, scripts/node-devnet/val-input.sh).
// Then the blocks the validator's own block store (JOURNAL.blocks) holds
// above that, committed the same way (vg_store_replay), so a restart
// resumes from its last committed height even when the input is stale;
// every committed block is appended to the store (vg_commit).
// Prints "node: anchored ...", "node: from the block store ..." and
// "node: caught up ...". Without block 0 it exits 1 (fail 60). An "E" line
// (node/genesis.sh with no RPC) in place of B 0 and R builds block 0 from
// the genesis file and the alloc (vg_gen_synth): a validator then starts
// from genesis with no tempo node. "F <path>" lines after the A/S lines
// load genesis state files (a state-bloat dump) into the alloc; "L ..."
// sizes the state ("genesis state files" below).
// "G *" (every peer) or "G <ed25519 key>" (that peer; one line each) names
// the tempolang peers the transactions the RPC pool turns pending are
// gossiped to on channel 6 (node_gossip_tx); a transaction gossiped to us
// (node_tx_in) enters the RPC pool as eth_sendRawTransaction's do, without
// being sent on again, so the next proposer holds it whichever validator
// it was sent to. tempo validators must not be named: they register no
// channel 6 and drop the connection.
// "D <word> ..." lines configure devp2p (net/dpeers.tl dw_config: "D key
// <path>", "D port <n>", "D peer enode://...", "D forks <gtime> <list>",
// "D net <id>"): after the catch-up the validator listens and dials with
// its persistent node key (prints "devp2p: enode://<key>@:<port> peers
// <n>", or "devp2p: ..." and runs without devp2p when the key or the
// port fails), and node_idle polls it: the transactions the RPC pool turns
// pending (not those a devp2p peer sent) are announced to tempo peers as
// NewPooledTransactionHashes and served from the mempool, and theirs enter
// the RPC pool as channel 6's do (node_dw_tx), so tempo and tempolang
// validators share one mempool.
//
// Hooks:
//   node_block      vt_node_block; a block whose parent is neither the tip
//                   nor held asks the resolver for the parent (backfill of
//                   the blocks between the catch-up and the first
//                   finalization seen), and a finalization that could not
//                   be applied is retried.
//   node_verify     the voter's context (sx_hook_*: epoch, view, parent
//                   view, the leader's key) checked against the block's
//                   TempoConsensusContext, then vt_node_verify: the block
//                   and its unfinalized ancestors executed over the full
//                   state, every root checked. Pending (2) asks the
//                   resolver for the block, or its first missing ancestor.
//                   A re-proposal of the epoch's last block (digest ==
//                   parent at that height) is valid; a verified block at
//                   the epoch's last height must carry the outcome we
//                   compute (vg_check_boundary, the epoch section below).
//   node_certify    vt_node_certify (verified, timestamp not ahead); the
//                   committed tip (a re-proposed boundary) certifies.
//   node_propose    re-proposes a parent at the epoch's last height; else
//                   vt_node_propose with this validator's context: a block
//                   on the parent built from the mempool (node/mempool.tl,
//                   the node input's "M <path>" line; polled here and on
//                   each finalization), with its real roots; its bytes
//                   are broadcast on channel 3 (tempo's broadcaster: the
//                   RLP block) and kept for the resolver. Prints
//                   "P <view> <number> <digest>[ t=<txs>] b=<ms>[ l| o]"
//                   (the block's transaction count, the build's time in
//                   ms, our dealer log or the outcome), "P <view>
//                   <number> <digest> r" (a re-proposal) or "P <view>
//                   fail <code>", each ending " w=<unix ms>" (the wall
//                   clock, vg_wall; F lines too). A built block's line
//                   also carries s=, x= (the selection's and execution's
//                   ms), c= (the selection cap) and its stages in us:
//                   pre= (0 built here, 1 by a forked child, 2 between
//                   messages), cls_us= lres_us= merge_us= (the selection's
//                   classification, lane nonce reads and merge), root_us=
//                   (receipts and state roots), seal_us=, lanes= (lanes
//                   read), ft_aa= ft_n= ft_f= ft_t= (0x76 transactions
//                   run since the last line and the handler's fast lanes'
//                   takes: node/handler_ft.tl), far= (this process's
//                   state-table probes past 1,024 cells since the last
//                   line), wait_us= (node_propose on this thread: the
//                   critical path), send_us= (the broadcast, done before
//                   the line), oc_us= (an outcome's computation). The
//                   build seals what executed by VG_BUILD_MS.
//                   The extra data is the epoch section's (vt_extra).
//   node_finalized  "F <view> <digest>[ *]" as the stub prints, then
//                   vt_node_finalized commits every block up to it (each
//                   block's state root checked, so a committed block is a
//                   state-root match with the proposer's). Prints
//                   " n=<number>" (the block's height) when the tip
//                   reached it, " pend" when
//                   blocks are missing (fetched, retried), " fail=<code>"
//                   when a block did not import, then " w=<unix ms>".
//   node_idle       between the validator's network polls: the mempool's
//                   source, devp2p, the gossip batch going out.
//   node_intake     between the validator's network polls when no
//                   consensus message waits: the intake queue (peers'
//                   transactions) and the JSON-RPC requests that are ready
//                   (node/val_rpc.tl), for about VG_IN_US.
//   node_stop       the committed state (the finalized tip's, every
//                   candidate's overlay dropped) as a node/snap.tl snapshot
//                   at path, with the network identities node/fin.tl
//                   learned from the outcomes of genesis and every
//                   committed boundary block, so the RPC follower
//                   (scripts/mixnet/tl-follow.sh SNAP) resumes after the
//                   tip instead of re-executing from genesis. Prints
//                   "snapshot <number> ... root=".
// A "node:" stats line goes to stderr at most every 10 s, on finalizations.

@deterministic;

var vg_lpk: [u8; 32];
var vg_pfin: u64;            // 32: a finalized digest not yet applied
var vga_pfin: [u8; 32];      // the 32 bytes vg_pfin points at (node_start)
var vg_pfin_on: u64;
var vg_pfin_epoch: Epoch;
var vg_pfin_view: View;
var vg_inrun: u64;
var vg_anchored: u64;
var vg_caught: u64;
var vg_ver_ok: u64;
var vg_ver_bad: u64;
var vg_ver_pend: u64;
var vg_prop_ok: u64;
var vg_prop_fail: u64;
var vg_n_fed: u64;          // round logs fed from committed blocks
var vg_fin_ok: u64;
var vg_fin_pend: u64;
var vg_fin_bad: u64;
var vg_back: u64;
var vg_n_stored: u64;        // committed blocks appended to the block store
var vg_n_certs: u64;         // their finalizations attached by the commit
var vg_prop_wait: u64;       // proposals on a parent not held or verified yet
var vg_pf_view: View;         // the last proposal failure printed
var vg_pf_code: u64;
var vg_last_stat: u64;
const VG_GMAX = 16;
var vg_g_all: u64;           // "G *": gossip to every peer
var vg_g_keys: u64;          // VG_GMAX x 32: the "G <key>" peers
@capacity(VG_GMAX, drop) var vg_g_n: u64;
var vg_n_gout: u64;          // transactions gossiped (messages queued)
var vg_n_gin: u64;           // gossiped to us
var vg_n_gnew: u64;          // of those, admitted to the pool
var vg_m_es: [u8; 28] = " seeds out/in/recovered/bad ";
var vg_m_gos: [u8; 32] = " gossip out/in/new ";
var vg_m_dw: [u8; 64] = " devp2p peers live/ever/dropped/dup/bad/dialfail/ratelimited ";
var vg_m_dw2: [u8; 48] = " hashes out/in/asked txs in/new/served ";
var vg_m_node: [u8; 16] = "node:";
var vg_m_anc: [u8; 32] = " anchored genesis ";
var vg_m_cu: [u8; 32] = " caught up to ";
var vg_m_cuf: [u8; 32] = " catch-up failed at ";
var vg_m_tip: [u8; 8] = " tip ";
var vg_m_ver: [u8; 32] = " verify ok/invalid/pending ";
var vg_m_prop: [u8; 32] = " propose ok/fail/wait ";
var vg_m_fin: [u8; 32] = " final ok/pending/fail ";
var vg_m_blk: [u8; 32] = " blocks committed ";
var vg_m_back: [u8; 16] = " backfill ";
var vg_m_code: [u8; 16] = " code ";
var vg_m_slots: [u8; 32] = " slots full/evicted ";
var vg_m_mpo: [u8; 16] = " mempool ";
var vg_m_mpr: [u8; 24] = " mempool read ";
var vg_m_mpb: [u8; 24] = " dup/bad ";
var vg_m_rpc: [u8; 8] = " rpc ";
var vg_m_ok: [u8; 8] = " ok";
var vg_m_fail: [u8; 8] = " fail";
var vg_m_ring: [u8; 16] = " rpc_ring ";
var vg_m_rfile: [u8; 8] = " file ";
var vg_m_ranon: [u8; 16] = " anonymous";
var vg_m_mp: [u8; 56] = " mempool live/in/seen/strike/bad/old/full/refused ";
// Build deadline (node/propose.tl vt_build_ms): what executed by then is
// sealed, so a proposal leaves well inside its view.
const VG_BUILD_MS = 300;
// Mempool classification after each finalized block (pr_preclassify): at
// most this long, as a peer's block arrives meanwhile.
const VG_PRECLASS_MS = 40;
// ... and between messages (node_idle): every VG_IDLE_MS the source is
// read and what arrived classified, for at most VG_IDLE_PRE_MS each time,
// so a build finds its entries classified and a peer's block finds its
// senders in the mempool whatever the rate (with classification only after
// finalized blocks, 80 of 197,000 senders at 5,000 tx/s came from it).
const VG_IDLE_MS = 25;
const VG_IDLE_PRE_MS = 10;
var vg_idle_t: u64;
// The selection's own budget (node/propose.tl vt_sel_ms).
const VG_SEL_MS = 100;
// The node input's "K <ms>" sets the build deadline (the selection a
// third of it).
var vg_build_ms: Millis;
var vg_sel_ms: Millis;
// Block cadence: tempo's leader builds for its target block time
// (--consensus.target-block-time, 550 ms by default) after the parent, so
// its block holds what the pool gathered over that time. A tl leader
// proposed as soon as the parent was notarized: on a mixed devnet its
// blocks came 50-150 ms after their parents with what had arrived since
// (at 2,000 tx/s, 59 txs a proposal and nine of ten empty, while tempo's
// carried 2,400), and on four tl validators the chain made 18 blocks a
// second, each verified, committed and served by every validator. So
// node_propose waits (returns 0; the voter asks again on its next step,
// at most 50 ms later) until the parent's timestamp plus VG_BLOCK_MS
// less the time the last build took, and a speculative build (below)
// starts no earlier. Not for the re-proposal of an epoch's last block,
// nor on a parent this validator holds neither as a candidate nor as its
// finalized tip. The node
// input's "T <ms>" sets it (0: propose at once, as before). 400 rather
// than tempo's 550: a lone validator fed by its RPC (docs/REAL_STATE.md's
// load) waited 111-116 ms of each ~350 ms block at 550 and 59-61 ms at
// 400, landing 32,148 -> 35,738 tx/s on the box A/B (docs/PERF.md).
const VG_BLOCK_MS = 400;
var vg_block_ms: Millis;
var vg_n_pace: u64;          // proposals that waited for the cadence
var vg_pace_v: u64;          // the view the wait began in, + 1
var vg_pace_t0: Millis;         // and when (ms)
var vg_pace_ms: Millis;         // the last proposal's wait (ms)
// Sender recovery workers (propose.tl rcw_start): the node input's
// "W <n>" line, 0 for none; without it a quarter of the CPUs, 2 to 16
// (lib/layout.tl).
var vg_recw: u64;
var vg_m_rw: [u8; 24] = "recovery workers ";
var vg_m_rws: [u8; 48] = " workers posted/taken/full/waits ";
var vg_m_vsw: [u8; 16] = ", verify's ";
var vg_m_cc: [u8; 16] = " bal_cached ";
// Speculative builds (node/propose.tl pr_sp_build): after a verified block of
// view v, between messages, the block this validator would propose at
// v + 1, in a forked child (propose.tl pr_fork; the node input's "P 1"
// builds here instead, "P 0" turns them off).
const VG_SPEC = 2;
var vg_spec: u64;
var vg_sp_pend: u64;
var vg_sp_par: [u8; 32];
var vg_sp_view: u64;
unitless vg_sp_view "the view after a VgView (vg_spec_want), handed on to View parameters: the seam between the narrowed VgView and View";
// A view restarts at 0 every epoch: it is the low part of a consensus
// position (the epoch, then the view), so ordering or equating two views
// decides nothing unless the epochs were settled beside it (tl0c/units.tl,
// 147: 42062a1a ordered a later epoch's views below the last epoch's).
unit VgPos;
unit VgView = VgPos & 4294967295;
var vg_sp_pview: VgView;
var vg_sp_epoch: Epoch;
var vg_sp_any: u64;               // 1 once a speculative build was wanted
var vg_m_sp: [u8; 24] = " spec built/used ";
var vg_m_fk: [u8; 32] = " spec forks/waits/lost ";
var vg_m_skip: [u8; 32] = " spec other leader ";
var vg_m_mh: [u8; 40] = " held blocks/marked/skipped/read ";  // node/pr_held.tl: kept blocks marked, entries marked, selection skips without a state read, replay/expiry drops that read state
var vg_m_cmp: [u8; 24] = " mempool compacted ";   // node/mempool.tl mp_compact: entries moved to the tail so a ring with holes admits
var vg_m_px: [u8; 48] = " par blocks/rep/run/nap/late/self ";   // with TL_PAR: verified, rebuilt and built (children's included); the committer's naps on records, records given up, txs run with the workers given up (this process's)
var vg_m_pre: [u8; 80] = " preclassified/senders from mempool/selection full/cap/slow ";
var vg_m_bt: [u8; 88] = " built txs/blocks/retry/empty/skip/early/cut/fee/expired/fallback/max_ms/basefee ";

@total @span(a, 32) fn vg_hex32(a: u64) -> u64 {
    vd_puthex(a, 32);
    return 0;
}

// The node's large mappings, each once (node/hex.tl's pool registry):
// "node: pool <name> 0x<address> <bytes>". The ones the runtime maps
// (the EVM's heap, the JSON scratch, the vote payload buffers) are noted
// here; the rest are noted where they are mapped (nd_pool_note).
var vg_m_npool: [u8; 16] = "node: pool ";
@total fn vg_pools() -> u64 {
    nd_pool_note(ev_fh, EV_FH, ND_P_EV_FH);
    nd_pool_note(js_in, JS_CAP, ND_P_JS_IN);
    nd_pool_note(js_scratch, JS_CAP, ND_P_JS_SCRATCH);
    nd_pool_note(j_nodes, J_NODE_CAP * 32, ND_P_J_NODES);
    nd_pool_note(j_hexc, J_NODE_CAP * 16, ND_P_J_HEXC);
    nd_pool_note(j_stk, J_STACK_CAP * 8, ND_P_J_STK);
    nd_pool_note(j_kids, J_STK_BYTES, ND_P_J_KIDS);
    nd_pool_note(vpx_pay, VPX_BUF, ND_P_VPX_PAY);
    nd_pool_note(vpx_buf, VPX_BUF, ND_P_VPX_BUF);
    let i = 0;
    while i < ND_PMAX fuel 64 {
        if nd_pa[i] != 0 && nd_pp[i] == 0 {
            nd_pp[i] = 1;
            na_eputs(bufaddr(vg_m_npool), 11);
            let k = 0;
            while k < 32 fuel 32 {
                let c = nd_pool_namec(nd_pt[i], k);
                if c == 0 {
                    break;
                }
                na_eput(c);
                k = k + 1;
            }
            na_eput(32);
            na_eput('0');
            na_eput('x');
            let a = nd_pa[i];
            let d = 0;
            while d < 12 fuel 12 {
                na_eput(hex_nib((a >> (44 - 4 * d)) & 15));
                d = d + 1;
            }
            na_eput(32);
            na_enum(nd_pn[i]);
            na_eput(10);
        }
        i = i + 1;
    }
    return 0;
}

@total fn vg_stats(force: u64) -> u64 {
    let now = sk_now_ms();
    if force == 0 {
        if now < vg_last_stat {
            return 0;
        }
        if now - vg_last_stat < 10000 {
            return 0;
        }
    }
    vg_last_stat = now;
    vg_pools();
    na_eputs(vg_m_node, 16);
    na_eputs(vg_m_tip, 8);
    na_enum(vt_tip_num);
    na_eputs(vg_m_ver, 32);
    na_enum(vg_ver_ok);
    na_eput(47);
    na_enum(vg_ver_bad);
    na_eput(47);
    na_enum(vg_ver_pend);
    na_eputs(vg_m_prop, 32);
    na_enum(vg_prop_ok);
    na_eput(47);
    na_enum(vg_prop_fail);
    na_eput(47);
    na_enum(vg_prop_wait);
    na_eputs(vg_m_fin, 32);
    na_enum(vg_fin_ok);
    na_eput(47);
    na_enum(vg_fin_pend);
    na_eput(47);
    na_enum(vg_fin_bad);
    na_eputs(vg_m_blk, 32);
    na_enum(vt_n_final);
    na_eputs(vg_m_back, 16);
    na_enum(vg_back);
    na_eputs(vg_m_code, 16);
    na_enum(vt_last_code);
    na_eputs(vg_m_slots, 32);
    na_enum(vt_n_full);
    na_eput(47);
    na_enum(vt_n_evict);
    if (vg_n_gout | vg_n_gin) != 0 {
        na_eputs(vg_m_gos, 32);
        na_enum(vg_n_gout);
        na_eput(47);
        na_enum(vg_n_gin);
        na_eput(47);
        na_enum(vg_n_gnew);
    }
    vg_in_stats();
    vg_pool_stats();
    spv_stats();
    if (vd_es_out | vd_es_got) != 0 {
        na_eputs(vg_m_es, 28);
        na_enum(vd_es_out);
        na_eput(47);
        na_enum(vd_es_got);
        na_eput(47);
        na_enum(vd_seeds);
        na_eput(47);
        na_enum(vd_es_bad);
    }
    if dw_on == 1 {
        na_eputs(vg_m_dw, 64);
        na_enum(dw_n_live);
        na_eput(47);
        na_enum(dw_n_lived);
        na_eput(47);
        na_enum(dw_n_drop);
        na_eput(47);
        na_enum(dw_n_dup);
        na_eput(47);
        na_enum(dw_n_bad);
        na_eput(47);
        na_enum(dw_n_dfail);
        na_eput(47);
        na_enum(dw_n_rate);
        na_eputs(vg_m_dw2, 48);
        na_enum(dw_n_aout);
        na_eput(47);
        na_enum(dw_n_ain);
        na_eput(47);
        na_enum(dw_n_req);
        na_eput(47);
        na_enum(dw_n_txin);
        na_eput(47);
        na_enum(dw_n_txnew);
        na_eput(47);
        na_enum(dw_n_served);
    }
    if mp_on == 1 {
        na_eputs(vg_m_mp, 56);
        na_enum(mp_live);
        na_eput(47);
        na_enum(mp_n_in);
        na_eput(47);
        na_enum(mp_n_seen);
        na_eput(47);
        na_enum(mp_n_strike);
        na_eput(47);
        na_enum(mp_n_bad);
        na_eput(47);
        na_enum(mp_n_old);
        na_eput(47);
        na_enum(mp_n_full);
        na_eput(47);
        na_enum(mp_n_refuse);
        na_eputs(vg_m_bt, 88);
        na_enum(vt_n_prop_tx);
        na_eput(47);
        na_enum(vt_n_prop_txblk);
        na_eput(47);
        na_enum(vt_n_build_retry);
        na_eput(47);
        na_enum(vt_n_build_empty);
        na_eput(47);
        na_enum(vt_n_build_skip);
        na_eput(47);
        na_enum(vt_n_build_early);
        na_eput(47);
        na_enum(vt_n_build_cut);
        na_eput(47);
        na_enum(vt_n_build_fee);
        na_eput(47);
        na_enum(vt_n_build_expired);
        na_eput(47);
        na_enum(vt_n_build_fallback);
        na_eput(47);
        na_enum(vt_build_ms_max);
        na_eput(47);
        na_enum(vt_n_build_basefee);
        na_eputs(vg_m_pre, 80);
        na_enum(vt_n_preclass);
        na_eput(47);
        na_enum(vt_n_mphint);
        na_eput(47);
        na_enum(vt_n_sel_full);
        na_eput(47);
        na_enum(vt_n_sel_cap);
        na_eput(47);
        na_enum(vt_n_sel_slow);
        na_eputs(vg_m_rws, 48);
        na_enum(vt_n_rcw_post);
        na_eput(47);
        na_enum(vt_n_rcw_hit);
        na_eput(47);
        na_enum(vt_n_rcw_full);
        na_eput(47);
        na_enum(vt_n_sel_wait);
        na_eputs(vg_m_cc, 16);
        na_enum(vt_n_sel_cc);
        na_eputs(vg_m_sp, 24);
        na_enum(vt_n_spec_built);
        na_eput('/');
        na_enum(vt_n_spec_used);
        na_eputs(vg_m_fk, 32);
        na_enum(vt_n_spec_forks);
        na_eput('/');
        na_enum(vt_n_spec_waits);
        na_eput('/');
        na_enum(vt_n_spec_lost);
        na_eputs(vg_m_skip, 32);
        na_enum(vg_n_sp_skip);
        na_eputs(vg_m_mh, 40);
        na_enum(vt_n_mh_blk);
        na_eput('/');
        na_enum(vt_n_mh_mark);
        na_eput('/');
        na_enum(vt_n_mh_skip);
        na_eput('/');
        na_enum(wsub(vt_n_build_expired, vt_n_mh_skip));
        na_eputs(vg_m_cmp, 24);
        na_enum(mp_n_compact);
    }
    vg_bp_stats();
    if imp_px_w != 0 {
        na_eputs(vg_m_px, 48);
        na_enum(imp_px_blocks);
        na_eput('/');
        na_enum(imp_px_rep);
        na_eput('/');
        na_enum(imp_px_run);
        na_eput('/');
        na_enum(imp_px_n1nap);
        na_eput('/');
        na_enum(imp_px_n1late);
        na_eput('/');
        na_enum(imp_px_n1self);
    }
    na_eput(10);
    na_eflush();
    return 0;
}

// Asks the resolver for digest d or the first missing block on its way
// back to the tip; 1 when something was asked for.
var vga_wd: [u8; 32];        // a copy of a 32-byte digest to pass on
@span(d, 32) fn vg_want_missing(d: u64, at: u64) -> u64 {
    // the window brings the blocks above the tip in height order
    if vg_sy_run == 1 {
        return 0;
    }
    let s = vt_find(d);
    if s == VT_NONE {
        if vg_inrun == 1 {
            mem_copy(bufaddr(vga_wd), d, 32);
            vd_wantv = wadd(vd_wantv, rv_want(bufaddr(vga_wd), at));
        }
        return 1;
    }
    let k = 0;
    while k < VT_DEPTH fuel VT_DEPTH {
        let pd = vpx_vpar(s);
        if vt_have_tip == 1 && mem_eq(pd, bufaddr(vt_tip), 32) == 1 {
            return 0;
        }
        let p = vt_find(pd);
        if p == VT_NONE {
            if vg_inrun == 1 {
                vg_back = wadd(vg_back, rv_want(pd, at));
            }
            return 1;
        }
        s = p;
        k = k + 1;
    }
    return 0;
}

fn vg_try_fin() -> u64 {
    if vg_pfin_on == 0 {
        return 0;
    }
    vg_commit(bufaddr(vga_pfin), vg_pfin_epoch, vg_pfin_view, 0, 0);
    // done once the tip is the block or above its height (a later
    // finalization committed it); its bytes missing keep it pending
    let ph = vg_height(bufaddr(vga_pfin));
    if vt_have_tip == 1 && (mem_eq(bufaddr(vt_tip), bufaddr(vga_pfin), 32) == 1 || (ph != U64_ALL && ph <= vt_tip_num)) {
        vg_pfin_on = 0;
        put('F');
        put(' ');
        put_num(vg_pfin_view);
        put(' ');
        vg_hex32(bufaddr(vga_pfin));
        put(' ');
        put('n');
        put('=');
        // the block's own height (the tip may be past it already)
        if ph != U64_ALL {
            put_num(ph);
        } else {
            put_num(vt_tip_num);
        }
        vg_wall();
        put(10);
        flush();
        vg_fin_ok = wadd(vg_fin_ok, 1);
        return 1;
    }
    vg_want_missing(bufaddr(vga_pfin), sx_now[0]);
    return 0;
}

// --- start ----------------------------------------------------------------------

// "M <path>": the mempool's source (node/mempool.tl: a file or FIFO of
// hex transactions, scripts/node-devnet/mempool-feed.sh), which proposals
// are built from.
fn vg_mempool_open() -> u64 {
    skip_sp();
    let p = nd_alloc(4096);
    let n = 0;
    let k = ip;
    while k < in_len && k < IN_CAP && inb[k] != ' ' && inb[k] != '
' && n < 4095 fuel 4096 {
        store8(p + n, inb[k]);
        n = n + 1;
        k = k + 1;
    }
    ip = k;
    store8(p + n, 0);
    let ok = mp_open(p);
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_mpo), 16);
    vga_puts(p, 4096);
    if ok == 1 {
        vga_puts(bufaddr(vg_m_ok), 8);
    } else {
        vga_puts(bufaddr(vg_m_fail), 8);
    }
    put(10);
    flush();
    return 0;
}

// The anchor (genesis) as the RPC's first block, once the genesis state is
// loaded (prestate_reset): the RPC reads state from its first block on.
var vg_rpc_anch: u64;
fn vg_rpc_anchor() -> u64 {
    if vg_rpc_anch == 1 || vg_anchored == 0 {
        return 0;
    }
    vg_rpc_anch = 1;
    return vgl_vr_anchor(vt_tip_raw, vt_tip_len);
}

// TL_TRACE=<n> (1..8) in the environment: trace lines on stdout, off by
// default (node/mempool.tl mp_tr: sampled transactions; drivers/
// sx_validator.tl vd_tr: "TB" stage lines, here b (build start), p
// (proposal sent, a = its transactions), v/w (verify start/end, a = the
// result), f (finalization seen), c (committed)).
var vg_tr_k: [u8; 16] = "TL_TRACE=";
fn vg_tr_init() -> u64 {
    let t = imp_env(bufaddr(vg_tr_k), 9, 0);
    if t > 8 {
        t = 8;
    }
    mp_tr = t;
    vd_tr = t;
    vd_es_on = imp_env(bufaddr(vd_es_k), 6, 1);
    // TL_RPC_HOLD_READY (node/vr_hold.tl), read before the mempool process forks
    vrh_rn = imp_env(bufaddr(vrh_k), 18, 0);
    vd_rx3_on = imp_env(bufaddr(vd_rx3_k), 7, 0);
    return 0;
}

// ---- genesis state files (node input "F <path>", "L <sizes>") ----------
// "F <path>": a genesis state file loaded into the alloc: after the last
// A/S line and before the first B line (block 0 is anchored there, or at
// the end of a genesis-only input; an E line may come before both, as
// genesis.sh writes it); several apply in order. A state-bloat dump v1
// (tempo-xtask generate-state-bloat; node/state_full.tl
// prestate_bloat_file), else node/store_load.tl's format (sb_store_load).
// Its slots merge with the alloc (a slot both set keeps the greater value),
// as the Rust reference's tempo init-from-binary-dump; every account it
// names must be an A line. Block 0 keeps the genesis file's header and
// alloc-only state root, and block 1 runs on the alloc and the file's state
// (state_full.tl's root alias). Prints "node: state file <path> ok
// <entries> <slots> <ms> ms" (or "fail <code>" and exits 1, fail 63).
// "L <accounts> <slots> <codes> <code bytes> <pool bytes>": the state
// tables' capacity and the trie node pool (0: a default). Read before any
// other line (vg_state_presize), like the F lines' total size, which sizes
// them when there is no L line.
var vg_m_sf: [u8; 16] = " state file ";
var vg_m_ms: [u8; 8] = " ms";

// The path at ip (NUL-terminated, at most 4095 bytes), in a new buffer.
fn vg_path_at() -> u64 {
    skip_sp();
    let p = nd_alloc(4096);
    let n = 0;
    let k = ip;
    while k < in_len && k < IN_CAP && inb[k] != ' ' && inb[k] != '
' && n < 4095 fuel 4096 {
        store8(p + n, inb[k]);
        n = n + 1;
        k = k + 1;
    }
    ip = k;
    store8(p + n, 0);
    return p;
}

fn vg_state_file() -> u64 {
    let p = vg_path_at();
    let t0 = sk_now_ms();
    let e = prestate_load_file(p);
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_sf), 16);
    vga_puts(p, 4096);
    if e != 0 {
        vga_puts(bufaddr(vg_m_fail), 8);
        put(32);
        put_num(e);
        put(10);
        flush();
        vd_die(63);
    }
    vga_puts(bufaddr(vg_m_ok), 8);
    put(32);
    put_num(sf_bl_n);
    put(32);
    put_num(st_sn);
    put(32);
    put_num(wsub(sk_now_ms(), t0));
    vga_puts(bufaddr(vg_m_ms), 8);
    put(10);
    flush();
    return 0;
}

// After the genesis load: "node: state files root <alloc + files>
// <ms> ms", the root block 1 runs on, and the time its first build took
// (vg_gen_synth then prints block 0's, the alloc-only root).
var vg_m_sfr: [u8; 24] = " state files root ";
var vg_sfr: [u8; 32];
fn vg_state_files_root() -> u64 {
    if vgl_sf_bl_root(bufaddr(vg_sfr)) == 0 {
        return 0;
    }
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_sfr), 24);
    vd_puthex(bufaddr(vg_sfr), 32);
    put(32);
    put_num(sf_bl_seal);
    vga_puts(bufaddr(vg_m_ms), 8);
    put(10);
    flush();
    return 0;
}

// Before the input loop: the L line, else the F lines' total size, sizes
// the state (it must be set before the first A line maps the tables).
fn vg_state_presize() -> u64 {
    let save = ip;
    let total = 0;
    let k = 0;
    let bol = 1;    // k starts a line
    while k < in_len && k < IN_CAP fuel IN_CAP {
        let c = inb[k];
        let tag = 0;
        if bol == 1 && k < IN_CAP - 1 && k + 1 < in_len {
            if inb[k + 1] == ' ' {
                tag = c;
            }
        }
        if tag == 'F' {
            ip = k + 1;
            total = wadd(total, sf_file_size(vg_path_at()));
        } else if tag == 'L' {
            ip = k + 1;
            let a = get_dec();
            let s = get_dec();
            let cs = get_dec();
            let cb = get_dec();
            let pool = get_dec();
            prestate_config(a, s, cs, cb, pool);
        }
        bol = 0;
        if c == '
' {
            bol = 1;
        }
        k = k + 1;
    }
    prestate_bloat_presize(total);
    ip = save;
    return 0;
}


// ---- block 0 from the genesis file ---------------------------------------
// "E <nonce> <timestamp> <gas limit> <base fee> <flags> <blob gas used>
// <excess blob gas> <difficulty> <mix hash> <coinbase> <extra data>"
// (src-tl/node/genesis.sh with no RPC: hex fields with 0x, the difficulty
// as 32 bytes) in place of B 0 and R: block 0 is built here, as reth's
// make_genesis_header and tempo's TempoChainSpec::from_genesis build it,
// once the A/S lines after it are loaded (the next B line or the end of the
// input): the state root is the loaded alloc's, the Tempo fields are general
// and shared gas limit 0 and timestamp_millis_part timestamp % 1000, and
// flags say which optional fields the forks active at genesis add (1 base
// fee, London at block 0; 2 withdrawals root and an empty withdrawals list,
// Shanghai; 4 blob gas used, excess blob gas and a zero parent beacon root,
// Cancun; 8 the empty requests hash, Prague). Then it anchors as an R line
// of block 0 does (vg_anchor0), so a validator starts from genesis with no
// tempo node to read block 0 from.
var vg_e_on: u64;
var vg_e_nonce: [u8; 64];        // 8
var vg_e_ts: Timestamp;
var vg_e_gl: u64;
var vg_e_bf: u64;
var vg_e_fl: u64;
var vg_e_bu: u64;
var vg_e_xb: u64;
var vg_e_diff: [u8; 64];         // 32
var vg_e_mix: [u8; 64];          // 32
var vg_e_cb: [u8; 64];           // 32 (20 used)
const VG_E_XCAP = 65536;
var vg_e_extra: [u8; VG_E_XCAP];   // the extra data, at most VG_E_XCAP bytes
var vg_e_xn: u64;
var vg_e_zero: [u8; 256];         // 256 zero bytes (parent hash, bloom, beacon root)
var vg_e_root: [u8; 64];         // 32
// sha256 of nothing: EIP-7685's requests hash with no requests
var vg_e_req: [u8; 64] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
var vg_m_egen: [u8; 32] = " genesis built, state root ";

fn vg_gen_line() -> u64 {
    if get_hex(bufaddr(vg_e_nonce), 64) != 8 {
        vd_die(61);
    }
    vg_e_ts = get_dec();
    vg_e_gl = get_dec();
    vg_e_bf = get_dec();
    vg_e_fl = get_dec();
    vg_e_bu = get_dec();
    vg_e_xb = get_dec();
    if get_hex(bufaddr(vg_e_diff), 64) != 32 || get_hex(bufaddr(vg_e_mix), 64) != 32 || get_hex(bufaddr(vg_e_cb), 64) != 20 {
        vd_die(61);
    }
    // the extra data: a DKG outcome is a few kB, the line's own bound
    skip_sp();
    let k = ip;
    while k < in_len && k < IN_CAP && inb[k] != ' ' && inb[k] != '\n' fuel IN_CAP {
        k = k + 1;
    }
    // past VG_E_XCAP bytes get_hex exits 5 before it stores
    if k < ip || k - ip > 2 * VG_E_XCAP + 2 {
        vd_die(61);
    }
    vg_e_xn = get_hex(bufaddr(vg_e_extra), VG_E_XCAP);
    vg_e_on = 1;
    return 0;
}

// node/import.tl's empty-trie and empty-ommers hashes (arena blocks of 32
// bytes imp_init allocates), as spans.
@halts("unreviewed") @span(return, 32) fn vg_empty_root() -> u64 {
    if imp_empty_root == 0 {
        exit(72);
    }
    return imp_empty_root;
}

@halts("unreviewed") @span(return, 32) fn vg_empty_ommers() -> u64 {
    if imp_empty_ommers == 0 {
        exit(72);
    }
    return imp_empty_ommers;
}

// Block 0 from the E line over the sealed alloc, into raw, anchored.
fn vg_gen_synth(gen: u64) -> u64 {
    vg_state_files_root();
    // the alloc's root: without the state files (F lines) block 1 runs on
    if state_genesis_root(bufaddr(vg_e_root)) != IfRes.Ok {
        vd_die(62);
    }
    let req = nd_alloc(32);
    let i = 0;
    while i < 32 fuel 32 {
        store8(req + i, (hex_val(vg_e_req[2 * i]) * 16 + hex_val(vg_e_req[2 * i + 1])) & 255);
        i = i + 1;
    }
    let z = imp_trim32(bufaddr(vg_e_diff));
    enc_init();
    let b = enc_list_begin();
    let h = enc_list_begin();
    enc_u64(0);
    enc_u64(0);
    enc_u64(vg_e_ts % 1000);
    let e = enc_list_begin();
    enc_str(bufaddr(vg_e_zero), 32);
    enc_str(vg_empty_ommers(), 32);
    enc_str(bufaddr(vg_e_cb), 20);
    enc_str(bufaddr(vg_e_root), 32);
    enc_str(vg_empty_root(), 32);
    enc_str(vg_empty_root(), 32);
    enc_str(bufaddr(vg_e_zero), 256);
    enc_str(bufaddr(vg_e_diff) + z, 32 - z);
    enc_u64(0);
    enc_u64(vg_e_gl);
    enc_u64(0);
    enc_u64(vg_e_ts);
    let xn = vg_e_xn;
    if xn > VG_E_XCAP {
        exit(72);
    }
    enc_str(bufaddr(vg_e_extra), xn);
    enc_str(bufaddr(vg_e_mix), 32);
    enc_str(bufaddr(vg_e_nonce), 8);
    if (vg_e_fl & 1) != 0 {
        enc_u64(vg_e_bf);
    }
    if (vg_e_fl & 2) != 0 {
        enc_str(vg_empty_root(), 32);
    }
    if (vg_e_fl & 4) != 0 {
        enc_u64(vg_e_bu);
        enc_u64(vg_e_xb);
        enc_str(bufaddr(vg_e_zero), 32);
    }
    if (vg_e_fl & 8) != 0 {
        enc_str(req, 32);
    }
    enc_list_end(e);
    enc_list_end(h);
    let t = enc_list_begin();
    enc_list_end(t);
    let o = enc_list_begin();
    enc_list_end(o);
    if (vg_e_fl & 2) != 0 {
        let w = enc_list_begin();
        enc_list_end(w);
    }
    enc_list_end(b);
    if cap_full != 0 || wp > RAW_CAP {
        vd_die(62);
    }
    let n = wp;
    mem_copy(raw, wb, n);
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_egen), 32);
    vg_hex32(bufaddr(vg_e_root));
    put(10);
    vg_anchor0(gen, n);
    return 0;
}

// raw (node/vectors.tl) as the RAW_CAP-byte block node_start allocated.
var vg_rawa: u64;
@trusted("vg_rawa is the RAW_CAP-byte arena block node_start allocated into raw (its only assignment, made with raw's; the arena never frees); halts unless raw is that block") @span(return, RAW_CAP) fn vg_rawb() -> u64 {
    if vg_rawa == 0 || raw != vg_rawa {
        rt_fatal(70);
        return 0;
    }
    return raw;
}

// Block 0 (n bytes in raw) as the anchor: the voter's genesis digest into
// gen, epoch 0's identity from its extra data, kept for the devp2p peers.
fn vg_anchor0(gen: u64, n: u64) -> u64 {
    if vt_anchor(raw, n) != 0 {
        vd_die(60);
    }
    vg_anchored = 1;
    // epoch 0's identity, from the genesis outcome
    if ep_hdr(mem_sl(vg_rawb(), RAW_CAP, 0, n), n) == 1 && ep_h_xn != 0 {
        let hn = ep_h_xn;
        nfin_learn(ep_hx(hn), hn);
    }
    mem_copy(gen, bufaddr(vt_tip), 32);
    // block 0 for the devp2p peers (node_dw_block)
    if n <= VG_GEN_MAX {
        vg_gen_raw = nd_alloc(n);
        mem_copy(vg_gen_raw, raw, n);
        vg_gen_n = n;
        mem_copy(bufaddr(vg_gen_h), gen, 32);
    }
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_anc), 32);
    mem_copy(bufaddr(vga_wd), gen, 32);
    vg_hex32(bufaddr(vga_wd));
    put(10);
    flush();
    return 0;
}

// The node input's "U 1" (or 2): each block the catch-up commits prints
// "node: vx <number> txs=<n> us=<us>", the time vt_at took executing it
// (decode, checks, execution and roots: what verifying it costs), for
// scripts/node-build/bench.sh CHECK=1.
var vg_vx: u64;
var vg_m_vx: [u8; 8] = " vx ";
var vg_m_vxt: [u8; 8] = " txs=";
var vg_m_vxu: [u8; 8] = " us=";
var vg_m_vxs: [u8; 16] = " vx summary";
var vg_m_vxh: [u8; 16] = " mp_hints=";
var vg_m_vxr: [u8; 16] = " rcw_hints=";
var vg_m_vxw: [u8; 16] = " rw_hints=";
var vg_m_vpx: [u8; 64] = " vpx forks/hands/early/waits/restarts/missed ";
// node/vpx.tl's counts (with TL_PAR)
fn vg_vpx_put() -> u64 {
    if imp_px_w == 0 {
        return 0;
    }
    vga_puts(bufaddr(vg_m_vpx), 64);
    put_num(vpx_forks);
    put(47);
    put_num(vpx_hands);
    put(47);
    put_num(vpx_early);
    put(47);
    put_num(vpx_waits);
    put(47);
    put_num(vpx_restarts);
    put(47);
    put_num(vpx_r_bad);
    return 0;
}
// "U 2" also fills the mempool before the catch-up's first block: the
// whole source (an "M" line before the blocks) is read, the recovery
// workers recover its senders and the entries are classified for the next
// block (pr_preclassify), as a validator that held the blocks'
// transactions in its pool before their proposals came.
var vg_vx_pw: u64;
var vga_bh: [u8; 64];        // the 64 bytes bh points at (node_start)
var vga_tmp: [u8; 64];       // the 64 bytes tmp points at (node_start)
@total @span(ts, 16) fn vga_nap(ts: u64) -> u64 {
    return syscall6(35, ts, 0, 0, 0, 0, 0);
}
var vg_m_vxp: [u8; 16] = " prewarm ";
fn vg_vx_prewarm() -> u64 {
    if vg_vx_pw == 1 || mp_fd == 0 {
        return 0;
    }
    vg_vx_pw = 1;
    flush();
    vh_fork_idle(1);
    rcw_start(vg_recw);
    vh_fork_idle(0);
    let t0 = sk_now_ms();
    let it0 = 0;
    while it0 < 1000000 && mp_poll(t0) > 0 fuel 1000000 {
        it0 = it0 + 1;
    }
    if it0 == 1000000 && mp_poll(t0) > 0 {
        rt_fatal(99);   // the old loop's fuel ran out
    }
    let ts: u64 = imp_p_ms;
    let idle = 0;
    let it1 = 0;
    while it1 < 100000000 && pr_pcq < mp_tail && idle < 20000 fuel 100000000 {
        let q = pr_pcq;
        pr_preclassify(wadd(ts, 1), 1000);
        if pr_pcq == q {
            idle = idle + 1;
            store64(bufaddr(vga_tmp), 0);
            store64(bufaddr(vga_tmp) + 8, 200000);
            vga_nap(bufaddr(vga_tmp));
        } else {
            idle = 0;
        }
        it1 = it1 + 1;
    }
    if it1 == 100000000 && pr_pcq < mp_tail && idle < 20000 {
        rt_fatal(99);   // the old loop's fuel ran out
    }
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_vxp), 16);
    put_num(mp_live);
    put(32);
    put_num(vt_n_rcw_hit);
    put(32);
    put_num(wsub(sk_now_ms(), t0));
    put(10);
    flush();
    return 0;
}

// After the catch-up, with "U 1": each block node_verify executed prints
// "node: vx <number> txs=<n> us=<us> view=<v> arr_ms=<ms> ok=<verdict>
// w=<unix ms>": vt_at's time for it and the time since its bytes arrived
// (node_block) to the verdict.
var vg_arr: [u64; VT_N];
var vg_arr_d: [u64; VT_N];          // the first 8 bytes of the digest it is for
var vg_m_vxv: [u8; 8] = " view=";
var vg_m_vxa: [u8; 16] = " arr_ms=";
var vg_m_vxo: [u8; 8] = " ok=";
// and where that time went: vs_ms from its arrival to node_verify, nb the
// blocks vt_at executed for it (more than 1: ancestors without an
// overlay), at_us their vt_apply time, nv_us node_verify's whole time,
// cached the ancestors positioned on from an overlay, vpx= TL_PAR's
// verify workers forked/restarted so far, hint= the last block's senders
// taken from the pool (the rest recovered in execution), hx_us the hints'
// time, rw= how many of those hints were recovered for it (voter.tl
// vt_rw_help; all / by the recovery workers), dl_us= the last seal of a
// verified block after its vote, so the block before this one's (voter.tl
// vt_settle: its us, the seals deferred and failed so far, the site that
// ran it, a VtSite, and the us from its verdict to it; dls= its split,
// vg_vx_dls), and with
// TL_STAGES=1 st= each import stage's us (node/import.tl ST_*) in it.
var vg_vs_us: u64;
var vg_vs_ms: Millis;
var vg_vs_n: u64;
var vg_vs_xus: u64;
var vg_vs_c: u64;
var vg_vs_st: [u64; 12];
var vg_m_vq1: [u8; 8] = " vs_ms=";
var vg_m_vq2: [u8; 8] = " nb=";
var vg_m_vq3: [u8; 8] = " at_us=";
var vg_m_vq4: [u8; 8] = " nv_us=";
var vg_m_vq5: [u8; 8] = " cached=";
var vg_m_vq6: [u8; 8] = " st=";
var vg_m_vq7: [u8; 8] = " vpx=";
var vg_m_vq8: [u8; 8] = " hint=";
var vg_m_vq9: [u8; 8] = " hx_us=";
// and the rest of node_verify's time, split: nvp= the us of node_verify's
// steps before the snapshot (vg_dl_run, sx_participant_pk, vpx_want) and
// of the previous call's steps after the vx line (vg_check_boundary,
// vg_spec_want); nvs= the snapshot's split of nv_us
// (node/voter.tl vt_nvs, its slots named there) and a last slot, the rest
// up to the vx line; hm= why senders were or were not taken from the pool
// (voter.tl vt_hm); snd= execution's senders (node/import.tl imp_sn_*):
// hinted/recovered/left to workers/the sender loop's us/hd_ftk_block's us;
// ft= the fast lanes' counts (node/handler_ft.tl hd_ft_c: 0x76
// transactions, expiring-nonce mark, fee lane, TIP-20 transfer lane).
var vg_nvp: [u64; 6];
var vg_vs_ft: [u64; 4];
var vg_m_vqa: [u8; 8] = " nvp=";
var vg_m_vqb: [u8; 8] = " nvs=";
var vg_m_vqc: [u8; 8] = " hm=";
var vg_m_vqd: [u8; 8] = " snd=";
var vg_m_vqe: [u8; 8] = " ft=";
var vg_m_vqg: [u8; 8] = " vsw=";
@total @pre(i < 6) fn vg_nv(i: u64, t0: u64) -> u64 {
    let t = imp_now_us();
    vg_nvp[i] = wsub(t, t0);
    return t;
}
var vg_m_vqf: [u8; 8] = " rw=";
var vg_m_vqh: [u8; 8] = " dl_us=";
// The vx line's flt=: this process's minor page faults (field 10 of
// /proc/self/stat, the count getrusage's ru_minflt gives) in node_verify of
// the block, then since the previous vx line (the arrivals, settles, builds
// and commits between them). A block path that allocates, maps or first
// touches memory, or writes pages a fork left copy-on-write, shows here.
var vg_flp: [u8; 4096] = "/proc/self/stat";
var vg_flb: [u8; 1024];
var vg_fl0: u64;                   // at vg_vx_snap
var vg_fl1: u64;                   // at the last vx line
var vg_m_vxf: [u8; 8] = " flt=";
@insns(42121) fn vg_minflt() -> u64 {
    let fd = syscall6(2, bufaddr(vg_flp), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let n = syscall6(0, fd, bufaddr(vg_flb), 1024, 0, 0, 0);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if slt(n, 1) == 1 || n > 1024 {
        return 0;
    }
    // after the last ')' (comm's end): state ppid pgrp session tty_nr
    // tpgid flags minflt
    let at = 0;
    let i = 0;
    while i < n && i < 1024 fuel 1024 {
        if vg_flb[i] == ')' {
            at = i + 1;
        }
        i = i + 1;
    }
    let f = 0;
    while at < n && at < 1024 && f < 8 fuel 1024 {
        if vg_flb[at] == ' ' {
            f = f + 1;
        }
        at = at + 1;
    }
    let v = 0;
    while at < n && at < 1024 fuel 1024 {
        let c = vg_flb[at];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        at = at + 1;
    }
    return v;
}
@insns(4708357943482) fn vg_vx_flt() -> u64 {
    let f = vg_minflt();
    vga_puts(bufaddr(vg_m_vxf), 5);
    put_num(wsub(f, vg_fl0));
    put('/');
    if vg_fl1 == 0 {
        put('?');
    } else {
        put_num(wsub(vg_fl0, vg_fl1));
    }
    vg_fl1 = f;
    return 0;
}
@insns(42493) fn vg_vx_snap() -> u64 {
    vg_fl0 = vg_minflt();
    vg_vs_us = imp_now_us();
    vg_vs_ms = sk_now_ms();
    vg_vs_n = vt_vx_n;
    vg_vs_xus = vt_vx_us;
    vg_vs_c = vt_n_cached;
    let i = 0;
    while i < 12 fuel 12 {
        vg_vs_st[i] = imp_st[i];
        i = i + 1;
    }
    i = 0;
    while i < 18 fuel 18 {
        vt_nvs[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 10 fuel 10 {
        vt_hm[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        vg_vs_ft[i] = hd_ft_c[i];
        i = i + 1;
    }
    vt_nv_t = vg_vs_us;
    imp_sn_hint = 0;
    imp_sn_rec = 0;
    imp_sn_px = 0;
    imp_sn_us = 0;
    imp_sn_ftk = 0;
    return 0;
}
// The vx line's dl_us= (voter.tl vt_settle): the last settle's us, the
// seals deferred and failed so far, its site and the us from its verdict.
// Budget: today's static bound, ratchets down (vga_puts and put_num at
// their fuel; target ~400: five short fields).
@insns(11583526805339)
fn vg_vx_dl() -> u64 {
    vga_puts(bufaddr(vg_m_vqh), 7);
    put_num(vt_ds_us);
    put('/');
    put_num(vt_n_ds);
    put('/');
    put_num(vt_n_dsfail);
    put('/');
    put_num(vt_ds_site);
    put('/');
    put_num(vt_ds_gap);
    return 0;
}

// The vx line's dls=: the last settle's split (voter.tl vt_settle): the us
// of its receipts kept (vt_rx_save) and of its seal (ovl_seal; disk3: the
// stager's entry, node/state_disk3_stx.tl d3x_build).
var vg_m_vqi: [u8; 8] = " dls=";
// Budget: today's static bound, ratchets down (vga_puts and put_num at
// their fuel; target ~300: two short fields).
@insns(4807142149377)
fn vg_vx_dls() -> u64 {
    vga_puts(bufaddr(vg_m_vqi), 5);
    put_num(vt_ds_rx);
    put('/');
    put_num(vt_ds_sl);
    return 0;
}

// Budget: today's static bound, ratchets down (vga_puts and put_num at
// their fuel; target ~3,000: a fixed set of short fields).
@insns(7084425078253526)
fn vg_vx_more(s: u64) -> u64 {
    vga_puts(bufaddr(vg_m_vq1), 7);
    let pr = 0;
    if s < VT_N && vg_vs_ms >= vg_arr[s] {
        put_num(wsub(vg_vs_ms, vg_arr[s]));
        pr = 1;
    }
    if pr == 0 {
        put('?');
    }
    vga_puts(bufaddr(vg_m_vq2), 4);
    put_num(wsub(vt_vx_n, vg_vs_n));
    vga_puts(bufaddr(vg_m_vq3), 7);
    put_num(wsub(vt_vx_us, vg_vs_xus));
    vga_puts(bufaddr(vg_m_vq4), 7);
    put_num(wsub(imp_now_us(), vg_vs_us));
    vga_puts(bufaddr(vg_m_vq5), 8);
    put_num(wsub(vt_n_cached, vg_vs_c));
    // TL_PAR's persistent workers (node/vpx.tl) so far: forks/restarts
    vga_puts(bufaddr(vg_m_vq7), 5);
    put_num(vpx_forks);
    put('/');
    put_num(vpx_restarts);
    // the last block's senders from the pool (voter.tl vt_mempool_hints;
    // the rest recovered in execution) and the hints' time
    vga_puts(bufaddr(vg_m_vq8), 6);
    put_num(vt_hx_got);
    vga_puts(bufaddr(vg_m_vq9), 7);
    put_num(vt_hx_us);
    // of those hints, the senders recovered for them (voter.tl vt_rw_help):
    // all / by the recovery workers
    vga_puts(bufaddr(vg_m_vqf), 4);
    put_num(vt_rw_got);
    put('/');
    put_num(vt_rw_jobs);
    let now = imp_now_us();
    vga_puts(bufaddr(vg_m_vqa), 5);
    let i = 0;
    while i < 6 fuel 6 {
        if i > 0 {
            put('/');
        }
        put_num(vg_nvp[i]);
        i = i + 1;
    }
    vga_puts(bufaddr(vg_m_vqb), 5);
    i = 0;
    while i < 18 fuel 18 {
        put_num(vt_nvs[i]);
        put('/');
        i = i + 1;
    }
    put_num(wsub(now, vt_nv_t));
    vga_puts(bufaddr(vg_m_vqc), 4);
    i = 0;
    while i < 10 fuel 10 {
        if i > 0 {
            put('/');
        }
        put_num(vt_hm[i]);
        i = i + 1;
    }
    vga_puts(bufaddr(vg_m_vqd), 5);
    put_num(imp_sn_hint);
    put('/');
    put_num(imp_sn_rec);
    put('/');
    put_num(imp_sn_px);
    put('/');
    put_num(imp_sn_us);
    put('/');
    put_num(imp_sn_ftk);
    vga_puts(bufaddr(vg_m_vqe), 4);
    i = 0;
    while i < 4 fuel 4 {
        if i > 0 {
            put('/');
        }
        put_num(wsub(hd_ft_c[i], vg_vs_ft[i]));
        i = i + 1;
    }
    if imp_st_on != 0 {
        vga_puts(bufaddr(vg_m_vq6), 4);
        let i = 0;
        while i < 12 fuel 12 {
            if i > 0 {
                put('/');
            }
            put_num(wsub(imp_st[i], vg_vs_st[i]));
            i = i + 1;
        }
    }
    return 0;
}
// The vx line's vsw=: verification's sender workers (voter.tl
// vt_vs_block), the last block's jobs posted, senders taken, jobs late,
// wait and post time (us).
fn vg_vx_vsw() -> u64 {
    vga_puts(bufaddr(vg_m_vqg), 5);
    put_num(vt_vs_np);
    put('/');
    put_num(vt_vs_took);
    put('/');
    put_num(vt_vs_late);
    put('/');
    put_num(vt_vs_wus);
    put('/');
    put_num(vt_vs_prep);
    return 0;
}
@insns(205393926352954) fn vg_vx_vline(digest: u64, r: u64) -> u64 {
    let s = vt_find(digest);
    let now = sk_now_ms();
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_vx), 8);
    if s == VT_NONE || s >= VT_N {
        put('?');
    } else {
        put_num(vt_num[s]);
    }
    vga_puts(bufaddr(vg_m_vxt), 8);
    put_num(vt_vx_ltx);
    vga_puts(bufaddr(vg_m_vxu), 8);
    put_num(vt_vx_last);
    vga_puts(bufaddr(vg_m_vxv), 8);
    put_num(sx_hook_view);
    vga_puts(bufaddr(vg_m_vxa), 16);
    mem_copy(bufaddr(vga_wd), digest, 8);
    let pr = 0;
    if s != VT_NONE && s < VT_N && vg_arr_d[s] == load64(bufaddr(vga_wd)) {
        let ar = vg_arr[s];
        if now >= ar {
            put_num(now - ar);
            pr = 1;
        }
    }
    if pr == 0 {
        put('?');
    }
    vga_puts(bufaddr(vg_m_vxo), 8);
    put_num(r);
    if s != VT_NONE && s < VT_N && vg_arr_d[s] == load64(bufaddr(vga_wd)) {
        vg_vx_more(s);
        vg_vx_vsw();
    } else {
        vg_vx_more(VT_N);
    }
    vg_vx_dl();
    vg_vx_dls();
    vg_wall();
    vg_vx_flt();
    put(10);
    return 0;
}

fn vg_vx_line(num: u64) -> u64 {
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_vx), 8);
    put_num(num);
    vga_puts(bufaddr(vg_m_vxt), 8);
    put_num(vt_vx_ltx);
    vga_puts(bufaddr(vg_m_vxu), 8);
    put_num(vt_vx_last);
    put(10);
    return 0;
}

// TL_PAR's default in the validator (node/import.tl imp_px_dflt): a quarter
// of the CPUs this process may run on (lib/layout.tl ly_count), so four
// validators on one box split it, and none below eight CPUs, where two
// workers lose to sequential verification. Verified blocks then run on
// persistent TL_PAR workers (node/vpx.tl) without anyone setting TL_PAR,
// and so do built blocks: TL_WARM_BUILD defaults to 1 here (node/import.tl
// imp_wm_hand), the speculative builder posting its block to the same
// workers rather than forking its own (TL_PAR_BUILD stays 0 under this
// default, so a build the workers cannot take runs sequentially). On a
// 22-CPU slice shared by four validators that is 5 workers each, the
// setting box 20e5 measured. TL_PAR=<n> in the environment still wins,
// TL_WARM_BUILD=0 keeps builds off the workers, TL_PAR=0 turns them off.
var vg_k_xe: [u8; 8] = "TL_XE=";
fn vg_par_default() -> u64 {
    let w = ly_count(LY_PAR);
    // xe's kernel (TL_XE=3 or 4 in an xe build, xe/xe_x3.tl) runs a block
    // only with no TL_PAR workers, and xe/xe_nb.tl's own drop of this
    // default comes at the first proposal, after node/import.tl
    // imp_px_init read it: without TL_PAR=0 in the environment every block
    // ran the general path. An xe validator's default is none.
    if FW_XE == 1 && imp_env(bufaddr(vg_k_xe), 6, 0) >= 3 {
        w = 0;
    }
    imp_px_dflt = w;
    imp_wm_dflt = 1;
    return 0;
}

// TL_BS_W=1: the block store's checksums and writes on a forked writer
// (net/bstore.tl bs_wstart), forked here, before the state loads, so it
// keeps few of the validator's pages. On by default from 4 CPUs (lib/
// layout.tl); TL_BS_W=0 keeps them on the validator's thread.
var vg_bsw_k: [u8; 16] = "TL_BS_W=";

var vg_k_sfh: [u8; 16] = "TL_SFH_MB=";

// "node: cipher jit <mode> chacha16=<0|1> chacha4= poly_ifma= poly=
// avx512f=<0|1> avx512bw= avx512vl= bmi2= osxsave= xcr0_zmm= avx512ifma=":
// which transport cipher path runs (crypto/chacha_jit.tl cp_use_jit: 3 the
// 16- and four-block AVX-512 ChaCha20 and the IFMA and scalar generated
// Poly1305, 2 both ChaCha20 kernels and the scalar Poly1305 (no IFMA), 1
// the generated Poly1305 over the tl0 ChaCha20, 0 tl0 both), each kernel
// in use (crypto/chacha20poly1305.tl cp_jit_cc16, cp_jit_cc, cp_jit_pz,
// cp_jit_py set), and the bits crypto/x86_jit.tl xjk_have read for it:
// CPUID.7 AVX512F, BW, VL and BMI2, CPUID.1 OSXSAVE, XCR0's SSE, AVX,
// opmask and ZMM state (0xe6) all on for the ChaCha20 kernels, and
// AVX512IFMA (CPUID.7 EBX bit 21) besides for the IFMA Poly1305.
var vg_m_cj: [u8; 24] = "node: cipher jit ";
var vg_m_cjk16: [u8; 16] = " chacha16=";
var vg_m_cjk4: [u8; 16] = " chacha4=";
var vg_m_cjkz: [u8; 16] = " poly_ifma=";
var vg_m_cjky: [u8; 8] = " poly=";
var vg_m_cjf: [u8; 16] = " avx512f=";
var vg_m_cjb: [u8; 16] = " avx512bw=";
var vg_m_cjv: [u8; 16] = " avx512vl=";
var vg_m_cjm: [u8; 8] = " bmi2=";
var vg_m_cjo: [u8; 16] = " osxsave=";
var vg_m_cjx: [u8; 16] = " xcr0_zmm=";
var vg_m_cji: [u8; 16] = " avx512ifma=";
fn vg_cj_line(mode: u64) -> u64 {
    let b7 = xjk_b7;
    vga_puts(bufaddr(vg_m_cj), 24);
    put_num(mode);
    vga_puts(bufaddr(vg_m_cjk16), 16);
    put_num(cp_jit_cc16 != 0);
    vga_puts(bufaddr(vg_m_cjk4), 16);
    put_num(cp_jit_cc != 0);
    vga_puts(bufaddr(vg_m_cjkz), 16);
    put_num(cp_jit_pz != 0);
    vga_puts(bufaddr(vg_m_cjky), 8);
    put_num(cp_jit_py != 0);
    vga_puts(bufaddr(vg_m_cjf), 16);
    put_num((b7 >> 16) & 1);
    vga_puts(bufaddr(vg_m_cjb), 16);
    put_num((b7 >> 30) & 1);
    vga_puts(bufaddr(vg_m_cjv), 16);
    put_num((b7 >> 31) & 1);
    vga_puts(bufaddr(vg_m_cjm), 8);
    put_num((b7 >> 8) & 1);
    vga_puts(bufaddr(vg_m_cjo), 16);
    put_num((xjk_c1 >> 27) & 1);
    vga_puts(bufaddr(vg_m_cjx), 16);
    if (xjk_xcr0 & 0xe6) == 0xe6 {
        put_num(1);
    } else {
        put_num(0);
    }
    vga_puts(bufaddr(vg_m_cji), 16);
    put_num((b7 >> 21) & 1);
    put(10);
    flush();
    return 0;
}

// TL_NETPROF=1: the network timing counters (net/peers.tl np_pf_*) on the
// validator's stat line (drivers/sx_validator.tl vd_np_stats); read once,
// here, before the mempool process forks. "node: netprof on clock_ns=<n>":
// one clock read's cost on this machine, each timed span holding about one.
var vg_k_np: [u8; 16] = "TL_NETPROF=";
var vg_m_np: [u8; 32] = "node: netprof on clock_ns=";
// TL_NSEND: sender processes seal and write every peer's records
// (net/peers.tl np_nq_start; docs/engine/sender.md), on by default when
// the node has peers at start (TL_NSEND=0 turns them off; a node without
// one starts none), as many as lib/layout.tl ly_nsend gives for its other
// members (TL_NSEND_N=<n> sets it; either way the count goes back through
// ly_use, so the "layout:" line's nsend= is what runs). Cloned in
// node_start after the cipher's generated code and TL_NETPROF so they have
// both, and before the mempool process forks. Every peer's buffers are
// faulted in first (np_static), their size from the memory layout found
// (np_ocap_for: memory.max or the RAM, the smaller). "node: nsend
// <senders> cpus <pool CPUs> members <m> buf <bytes>", senders 0 when none
// run.
var vg_k_ns: [u8; 16] = "TL_NSEND=";
var vg_k_nsn: [u8; 16] = "TL_NSEND_N=";
var vg_m_ns: [u8; 16] = "node: nsend ";
var vg_m_ns1: [u8; 8] = " cpus ";
var vg_m_ns2: [u8; 16] = " members ";
var vg_m_ns3: [u8; 8] = " buf ";
var vg_m_nsx: [u8; 80] = "node: the memory limit leaves no room for the peers' buffers; MiB, needed: ";

// The voter's host world in the full node (tl0c/det.tl): consensus/ is
// deterministic up to these hooks and consensus/vcfg.tl's state read (the
// simulation runs it against its own hooks, drivers/vopr.tl); the node
// behind them is not yet a root (it forks workers over shared memory,
// madvises, yields and reads its environment).
world node_host {
    host: node_start, node_block, node_verify, node_certify, node_propose, node_finalized,
          node_peer_addr, node_active, node_sync, node_sync_later, node_sync_commit,
          vc_sload;
    clock: vga_nap, vg_cpu_ms;
    env: vg_minflt;
}


// The node's first-use buffers (node/, consensus/, net/), made here before
// the first fork rather than on the block path: each only maps or reserves
// memory (nd_mmap, the arena) or writes a few constants the block path reads,
// so the run touches the same pages; a worker forked later inherits the
// untouched private mapping in place of making its own.
@init fn nd_warm() -> u64 {
    sh_init();
    enc_init();
    if_bh_init();
    np_init();
    ca_init();
    imp_nologs_once();
    pxs_wb_map();
    rj_buf_once();
    pf_buf_init();
    flt_init();
    pla_ring_once();
    pl_exec_bufs();
    pl_envsave_buf();
    pl_tmp_buf();
    rpc_fbuf();
    pl_static_init();
    rjm_map();
    ra_bufs();
    rg_cache_buf();
    rq_buf_map();
    rc_init();
    rjc_init();
    rw_init();
    ro_init();
    vg_dwbp();
    vg_ep_init();
    vg_bd_dig_once();
    cw_init();
    vcv_init();
    dp_bufs();
    rv_sy_alloc();
    rv_dv_alloc();
    pr_fee_buf();
    sc_tab_buf();
    // the DKG check's constants (node/dkg.tl; the BLS code it needs is
    // built by main's cwv_init in every run), the SHA-NI probe exec_init's
    // pc_jit_init runs in every run (crypto/x86_jit.tl), and the devp2p
    // slots' buffers, mapped untouched (net/dpeers.tl)
    dkg_init();
    xjn_have();
    dw_bufs();
    return 0;
}

// node_start's peers' buffers and senders (vg_k_ns above): the senders
// started. Stops the process (76) when the memory leaves no room for the
// buffers, before any of them or any worker starts.
fn vg_nsend() -> u64 {
    let m = 0;
    let i = 0;
    while i < np_n && i < NP_MAX fuel NP_MAX {
        if i != np_me {
            m = wadd(m, 1);
        }
        i = i + 1;
    }
    // the memory layout found, in bytes (0: unknown, no limit)
    let mib = ly_mib();
    let mx = 0;
    if mib < 1099511627776 {
        mx = wmul(mib, 1048576);
    }
    let cap = np_ocap_for(mx);
    // a node with no other member sends and reads nothing: its buffers
    // are not faulted in
    let ok = 0;
    if m == 0 {
        ok = np_cap_set(cap);
    } else {
        ok = np_static(cap);
    }
    if ok == 0 {
        vga_puts(bufaddr(vg_m_nsx), 80);
        put_num(mx / 1048576);
        put(32);
        // half of the memory limit holds the ring, the receive buffers and the
        // outbound ones at NP_OFLOOR each
        put_num((NQ_SHB + NP_RALL + NP_MAX * NP_OFLOOR) / 524288);
        put(10);
        flush();
        exit(76);
    }
    if m > 0 {
        // the network's scratch slot (np_buf, npv_out, np_tx: shared, so a
        // fork leaves it fault-free) present now, in this process, before
        // the senders and every other process fork from it
        nd_prefault(np_xslot(), NP_XALL, 1);
    }
    let s = 0;
    if m > 0 && imp_env(bufaddr(vg_k_ns), 9, 1) != 0 {
        s = imp_env(bufaddr(vg_k_nsn), 11, 0);
        if s == 0 {
            s = ly_nsend(m);
        }
        if s > NQ_SMAX {
            s = NQ_SMAX;
        }
    }
    let q = 0;
    if s > 0 {
        q = np_nq_start(s);
    }
    ly_use(LY_NSEND, q);
    if q == 0 && m > 0 {
        // this process seals: the outbound buffers are its
        np_static_ob();
    }
    vga_puts(bufaddr(vg_m_ns), 16);
    put_num(q);
    vga_puts(bufaddr(vg_m_ns1), 8);
    put_num(ly_pool());
    vga_puts(bufaddr(vg_m_ns2), 16);
    put_num(m);
    vga_puts(bufaddr(vg_m_ns3), 8);
    put_num(np_ocap);
    put(10);
    flush();
    return q;
}

fn node_start(gen: u64) -> u64 {
    // the consensus listener (drivers/sx_validator.tl np_listen, before
    // this): closed in every forked worker (node/hex.tl nd_lfd_drop)
    nd_lfd_add(np_lfd, ND_LFD_CONS);
    xe_warm();                      // xe's first-use buffers mapped before any fork (src-tl/xe/xe_glue.tl; a no-op without xe)
    // the handler's and exec's buffers, mapped before any fork (node/handler.tl hd_static_init)
    hd_static_init();
    nd_warm();    // the node's first-use buffers at startup, before any fork
    // the history ring's MiB (node/state_full.tl sfh_init; 0: its default)
    nd_sfh_mb = imp_env(bufaddr(vg_k_sfh), 10, 0);
    if imp_env(bufaddr(vg_bsw_k), 8, ly_count(LY_BSW)) == 1 {
        ly_use(LY_BSW, 1);
        bs_wstart();
    }
    vg_tr_init();
    // the buffers first used later, mapped now (static allocation:
    // node/voter.tl vt_init)
    vt_init();
    imp_bm_once();
    vg_par_default();
    tempo_schemas();
    // the transport's ChaCha20-Poly1305 on generated code (crypto/chacha_jit.tl)
    vg_cj_line(cp_use_jit());
    if imp_env(bufaddr(vg_k_np), 11, 0) == 1 {
        let cns = np_pf_start();
        vga_puts(bufaddr(vg_m_np), 32);
        put_num(cns);
        put(10);
        flush();
    }
    vg_nsend();
    raw = nd_alloc(RAW_CAP);
    vg_rawa = raw;
    bh = bufaddr(vga_bh);
    tmp = bufaddr(vga_tmp);
    vg_pfin = bufaddr(vga_pfin);
    let pa = nd_alloc(64);
    let pb = nd_alloc(64);
    let pc = nd_alloc(1048576);
    pr_init();
    nfin_init();
    // no per-transaction TXG debug lines (every block is executed here)
    if_txquiet = 1;
    // epoch boundaries write the committee (node_adapter.tl na_committee)
    imp_epoch_len = ep_len;
    if_epoch_len = ep_len;
    read_in();
    vg_state_presize();
    vg_recw = ly_count(LY_RCW);
    vg_spec = VG_SPEC;
    vg_build_ms = VG_BUILD_MS;
    vg_sel_ms = VG_SEL_MS;
    vg_block_ms = VG_BLOCK_MS;
    let chain = 4217;
    let inited = 0;
    let num = 0;
    let cfail = 0;
    let it = 0;
    while it < 100000000 fuel 100000000 {
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'C' {
            chain = get_dec();
        } else if tag == 'V' {
            // V <fork ordinal> <timestamp | n> and V g <gas>: the genesis
            // chainspec's schedule (node/genesis.sh), which the builder and
            // every other driver apply too; the chain id's built-in
            // schedule (1337: T13 at genesis) holds only without V lines
            if imp_v_line() != 0 {
                px_exit(41);
            }
        } else if tag == 'M' {
            vg_mempool_open();
        } else if tag == 'W' {
            vg_recw = get_dec();
        } else if tag == 'P' {
            vg_spec = get_dec();
        } else if tag == 'K' {
            vg_build_ms = get_dec();
            vg_sel_ms = vg_build_ms / 3;
        } else if tag == 'T' {
            vg_block_ms = get_dec();
        } else if tag == 'G' {
            vg_gossip_line();
        } else if tag == 'I' {
            vg_bp = vg_bp_mode(get_dec());
        } else if tag == 'D' {
            vg_devp2p_line();
        } else if tag == 'J' || tag == 'Q' || tag == 'X' || tag == 'Y' {
            // a second RPC port, the faucet, metrics (node/val_harness.tl)
            let jp = vh_line(tag);
            if tag == 'J' {
                // node/val_rpc.tl vr_listen: bit 32, the second listener
                let r = 1;
                if jp < 65536 {
                    r = vr_listen(jp | (1 << 32));
                }
                vh_ok(r);
            }
        } else if tag == 'U' {
            vg_vx = get_dec();
        } else if tag == 'H' {
            // H <port> [<bytes>]: the RPC's block ring in that many bytes
            // (node/rpc.tl, default RS_CAP)
            let port = get_dec();
            let ringb = get_dec();
            if ringb != 0 && rpc_on == 0 {
                rs_cap = ringb;
            }
            // [<a.b.c.d>]: the address it binds (node/val_harness.tl)
            vh_addr();
            vga_puts(bufaddr(vg_m_node), 16);
            vga_puts(bufaddr(vg_m_rpc), 8);
            put_num(port);
            // the mempool process (node/spv.tl) by default: TL_SPLITVAL=0
            // keeps the validator one process
            spv_dflt = 1;
            if vr_listen(port) == 0 {
                vga_puts(bufaddr(vg_m_ok), 8);
            } else {
                vga_puts(bufaddr(vg_m_fail), 8);
            }
            put(10);
            // the block ring's size and backing (node/rpc.tl rs_fmap)
            vga_puts(bufaddr(vg_m_node), 16);
            vga_puts(bufaddr(vg_m_ring), 16);
            put_num(rs_cap);
            if rs_fback == 1 {
                vga_puts(bufaddr(vg_m_rfile), 8);
                vga_puts(bufaddr(rs_fpath), 4112);
            } else {
                vga_puts(bufaddr(vg_m_ranon), 16);
            }
            put(10);
            flush();
        } else if tag == 'B' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                vt_init();
                vpx_init();
                nfin_chain = chain;
                inited = 1;
            }
            num = get_dec();
            get_hex(bufaddr(vga_bh), 64);
            get_dec();
            // ends the genesis load on the first block after it (st_load_done)
            prestate_reset();
            if vg_anchored == 0 && vg_e_on == 1 {
                vg_gen_synth(gen);
            }
            vg_rpc_anchor();
        } else if tag == 'E' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                vt_init();
                vpx_init();
                nfin_chain = chain;
                inited = 1;
            }
            num = 0;
            prestate_reset();
            vg_gen_line();
        } else if tag == 'F' {
            vg_state_file();
        } else if tag == 'A' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            let pnonce = get_dec();
            let cl = get_hex(pc, 1048576);
            if cl > 1048576 {
                cl = 1048576;           // get_hex writes at most its cap
            }
            prestate_account(pa, pb, pnonce, pc, cl);
        } else if tag == 'S' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            get_hex(pc, 1048576);
            prestate_slot(pa, pb, pc);
        } else if tag == 'R' {
            let n = get_hex(vg_rawb(), RAW_CAP);
            if vg_anchored == 0 {
                if num != 0 {
                    vd_die(60);
                }
                vg_anchor0(gen, n);
            } else {
                if vg_vx == 2 {
                    vg_vx_prewarm();
                }
                vt_node_block(bufaddr(vga_bh), raw, n);
                vg_commit(bufaddr(vga_bh), 0, num, 0, 0);
                if mem_eq(bufaddr(vt_tip), bufaddr(vga_bh), 32) == 0 {
                    vga_puts(bufaddr(vg_m_node), 16);
                    vga_puts(bufaddr(vg_m_cuf), 32);
                    put_num(num);
                    vga_puts(bufaddr(vg_m_code), 16);
                    put_num(vt_last_code);
                    put(10);
                    cfail = 1;
                    break;
                }
                vg_caught = wadd(vg_caught, 1);
                vg_input_boundary(mem_sl(vg_rawb(), RAW_CAP, 0, n), n);
                if vg_vx != 0 {
                    vg_vx_line(num);
                }
            }
        } else {
            skip_line();
        }
        it = it + 1;
    }
    if it == 100000000 {
        px_exit(99);   // the old loop's fuel ran out
    }
    if vg_anchored == 0 && vg_e_on == 1 {
        prestate_reset();
        vg_gen_synth(gen);
    }
    if vg_anchored == 0 {
        vd_die(60);
    }
    prestate_reset();
    vg_rpc_anchor();
    if cfail == 0 {
        vg_store_replay();
    }
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(vg_m_cu), 32);
    put_num(vt_tip_num);
    put(32);
    mem_copy(bufaddr(vga_wd), bufaddr(vt_tip), 32);
    vg_hex32(bufaddr(vga_wd));
    put(10);
    if vg_vx != 0 {
        // the stages (TL_STAGES=1), the senders taken from the mempool and
        // TL_PAR's counts over the catch-up
        vga_puts(bufaddr(vg_m_node), 16);
        vga_puts(bufaddr(vg_m_vxs), 16);
        imp_st_summary();
        vga_puts(bufaddr(vg_m_vxh), 16);
        put_num(vt_n_mphint);
        vga_puts(bufaddr(vg_m_vxr), 16);
        put_num(vt_n_rwhint);
        // senders the workers and the thread recovered for vt_mp_hints
        // (voter.tl vt_rw_help)
        vga_puts(bufaddr(vg_m_vxw), 16);
        put_num(vt_n_rw);
        vg_vpx_put();
        imp_px_summary();
        put(10);
    }
    if mp_fd != 0 {
        // what the mempool source holds already
        let a = mp_poll(sk_now_ms());
        vga_puts(bufaddr(vg_m_node), 16);
        vga_puts(bufaddr(vg_m_mpr), 24);
        put_num(a);
        vga_puts(bufaddr(vg_m_mpb), 24);
        put_num(mp_n_dup);
        put(47);
        put_num(mp_n_bad);
        put(10);
    }
    if dw_cfg == 1 {
        mem_copy(bufaddr(vga_wd), gen, 32);
        dw_start(bufaddr(vga_wd), chain);
    }
    // TL_SPLITVAL (default 1): admission in a process of its own (node/spv.tl),
    // forked before the recovery workers so each process has its own
    // the RPC's front workers and the metrics process (node/val_harness.tl)
    // (vr_listen bit 33: after J, so its listener is in their set)
    if FW_XE == 1 {
        // xe's intake (STATE_FILES=xe): its front workers start after its
        // rings (src-tl/xe/xe_in.tl xin_listen)
        xin_listen();
    } else {
        vr_listen(1 << 33);
    }
    // the speculative child's mappings (node/propose.tl pr_fork, node/
    // pr_bp.tl), mapped and pre-faulted now: none on a block
    if vg_spec == 2 {
        pr_fx_init();
        if vg_bp != 0 {
            pb_xinit();
        }
    }
    vh_go();
    spv_start();
    if vg_fed() == 1 {
        // sender recovery workers for the mempool (propose.tl rcw_start)
        flush();
        vh_fork_idle(1);
        let nw = ly_use(LY_RCW, rcw_start(vg_recw));
        // and for the senders of peers' blocks the pool lacks (voter.tl
        // vt_vs_start)
        let nv = vt_vs_start();
        vh_fork_idle(0);
        vga_puts(bufaddr(vg_m_node), 16);
        vga_puts(bufaddr(vg_m_rw), 24);
        put_num(nw);
        vga_puts(bufaddr(vg_m_vsw), 16);
        put_num(nv);
        put(10);
    }
    // the mempool's slot buffers faulted in before the clock (node/mempool.tl mp_touch)
    mp_touch();
    flush();
    // the machine, the cores held for the leader (and admission) and every
    // pool's count: one line (lib/layout.tl). TL_PAR's workers as
    // node/import.tl imp_px_init started them (TL_PAR, or vg_par_default's
    // ly_count), not the starred default.
    ly_use(LY_PAR, imp_px_w);
    ly_report();
    vg_inrun = 1;
    return 0;
}

// --- transaction gossip (channel 6) -------------------------------------------------

fn vg_gossip_line() -> u64 {
    let k = ip;
    while k < in_len && k < IN_CAP && inb[k] == ' ' fuel IN_CAP {
        k = k + 1;
    }
    ip = k;
    // devp2p then announces the pool to tempo peers only (net/dpeers.tl dw_tl)
    dw_skip_tl = 1;
    if k < in_len && k < IN_CAP && inb[k] == '*' {
        vg_g_all = 1;
        ip = k + 1;
        return 0;
    }
    if vg_g_keys == 0 {
        vg_g_keys = nd_alloc(32 * VG_GMAX);
    }
    if get_hex(bufaddr(vga_tmp), 64) == 32 && vg_g_n < VG_GMAX {
        mem_copy(vg_gkey(vg_g_n), tmp, 32);
        vg_g_n = vg_g_n + 1;
    }
    return 0;
}

// Sends one channel 6 message to the gossip peers (the "G" lines): the
// number of peers it was queued for.
// The "G <key>" peer j's 32-byte key.
@span(return, 32) fn vg_gkey(j: u64) -> u64 {
    if vg_g_keys == 0 || j >= VG_GMAX { rt_fatal(99); return 0; }
    return vg_g_keys + 32 * j;
}

// Budget: today's static bound, ratchets down (np_send_framed to every member).
@insns(126866362368)
@total @span(p, n) fn vg_gossip_send(p: u64, n: u64) -> u64 {
    let k = 0;
    if vg_g_all == 1 {
        k = np_bcast(6, 0, p, n);
    } else {
        let j = 0;
        while j < vg_g_n fuel VG_GMAX {
            let i = np_index(vg_gkey(j));
            if i != U64_ALL && i != np_me {
                k = wadd(k, np_send0(i, 6, 0, p, n));
            }
            j = j + 1;
        }
    }
    return k;
}

// --- transaction gossip in batches, intake off the consensus path ----------------
//
// Gossip out. Each transaction the RPC pool turns pending was one channel 6
// message to every peer: at 10,000 tx/s into four validators each one
// sealed and wrote 7,500 messages a second to every peer and read and
// decrypted 22,500, a network poll each, in the streams that carry its
// votes. node_gossip_tx now appends the transaction to a batch (tag
// VG_GB_TAG, version 2, then per transaction a u64 LE length, the 20-byte
// sender its pool recovered and its bytes; version 1, without the sender,
// is still read) that goes out VG_GB_MS after its first transaction
// (node_idle) or when VG_GB_CAP bytes are reached. The RPC pool hands each
// entry to it once, as it first turns pending (node/rpc_pool.tl
// pl_sink_new), and a peer's copy of one the pool holds or a block
// included is not queued (vg_n_iq_known).
//
// Intake. A transaction from a peer (a batch's, an older peer's single
// one, or devp2p's, node_dw_tx) is not admitted where it is read: it is
// copied to the intake queue (VG_IQ_CAP bytes; one that does not fit is
// dropped, a peer's copy: the validator it was sent to holds it). The
// loop drains the queue between its network polls (node_intake, called by
// drivers/sx_validator.tl only when no message was waiting, or after a
// burst of them), for about VG_IN_US together with the RPC's requests:
// each queued transaction is posted to the sender recovery workers
// (node/propose.tl rcw_*, up to VG_IQ_AHEAD ahead of admission) and
// admitted (node/rpc_pool.tl's rules) once its worker is done, so the
// validator's thread does not recover a peer's sender nor wait for one
// (only a job still not done VG_IQ_WAIT_MS after it was posted is
// recovered there). A transaction both channel 6 and devp2p bring is
// queued once (vg_seen), and devp2p does not ask for one queued lately.
// Before, channel 6 and devp2p admitted each transaction as it was read,
// its sender recovered on the validator's thread (some 55 us), and the
// RPC served 16 requests of 100 transactions between two polls.
const VG_GB_TAG = 0xf6;
const VG_GB_CAP = 262144;      // a batch's bytes
const VG_GB_MS = 5;            // a batch waits at most this long
const VG_IQ_CAP = 16777216;    // the intake queue's bytes (some 100,000 transfers)
const VG_IQ_AHEAD = 4096;      // queued transactions posted ahead of admission
const VG_IQ_SELF = 18446744073709551615;  // a record's job: none; a wrap marker's length
const VG_IN_US = 2000;         // node_intake's budget a call
var vg_gb: u64;                // the batch going out
var vg_gbn: u64;               // its bytes (2: empty)
var vg_gbt: u64;               // the time of its first transaction
var vg_n_gbout: u64;           // batches sent
var vg_n_gbin: u64;            // batches received
var vg_iq: u64;                // the queue: records of a u64 length, a u64 job (position + 1), the hash and the bytes, 8-aligned
const VG_IQ_HDR = 88;           // length, job, hash, the time it was posted (ms), 1 + the peer's sender, the sender (20)
const VG_IQ_WAIT_MS = 50;       // a job not done this long after it was posted is recovered here
// Hashes queued lately (VG_SEEN slots of a hash's first 8 bytes, the
// newest one in its slot): a transaction channel 6 and devp2p both bring
// is queued once, and devp2p does not ask for one that is queued.
const VG_SEEN = 262144;
var vg_seen: u64;              // 0, or bufaddr(vga_seen) once the queue is up
var vga_seen: [u8; 8 * VG_SEEN];  // words: the hashes' first words, by that word % VG_SEEN
var vga_iqa: [u8; VG_IQ_CAP];  // the intake queue's bytes (vg_iq points here once up)
var vga_from: [u8; 24];        // a copy of a record's 20-byte peer sender
var vg_n_iq_dup: u64;          // not queued: queued lately
var vg_n_iq_known: u64;        // not queued: the pool holds it or a block included it
var vg_n_iq_claim: u64;        // admitted with the sender the peer sent (its job not done yet)
var vg_iq_h: u64;              // admitted up to (byte position)
var vg_iq_p: u64;              // posted to the workers up to
var vg_iq_t: u64;              // queued up to
var vg_iq_n: u64;              // records queued, not admitted
@capacity(VG_IQ_AHEAD, drop) var vg_iq_np: u64;  // of which posted
var vg_iq_hi: u64;             // the most bytes queued at once (since the last stats line)
var vg_n_iq_in: u64;           // queued
var vg_n_iq_drop: u64;         // dropped: the queue was full
var vg_n_iq_shed: u64;         // dropped: the RPC was holding (vr_hold)
var vg_n_iq_adm: u64;          // admitted (tried)
var vg_n_iq_self: u64;         // of which recovered on this thread (no job)
var vg_n_iq_late: u64;         // of those, their job late
var vg_in_rpc_max: u64;        // the longest RPC part of a node_intake call (us)
var vg_n_in_slow: u64;         // node_intake calls over twice their budget
var vg_in_max: u64;            // the longest node_intake call (us, since the last stats line)
var vg_xe_hot: u64;            // xe: node_intake stays hot until then (ms), after a drain that admitted records
var vg_in_hot: u64;            // the RPC's busy level at the last node_intake
var vg_m_in: [u8; 128] = " intake q/hi/in/dup/drop/adm/self/late/new/bout/bin/slow/max_us/rpc_max_us/known/reoffer/claim/full/low/other ";
// Peers' copies of committed transactions (TL_GOSSIP_DUPF, default 1; 0:
// off). Every validator gossips each transaction its RPC admits to every
// peer, and a peer's intake queue runs seconds behind under load, so by the
// time a copy reaches admission the validator that sent it has often led a
// block with it: on AWS (4 validators, uncapped, ~25.7k tx/s) 0.49-0.72M
// of each validator's ~1.4M gossiped admissions a phase were such copies,
// each posted to a recovery worker, decoded and validated only to be
// refused (an expiring nonce already included): 33-48 s of the mempool
// process's 90 s phase, while 0.27-0.48M new ones fell off its full intake
// queue. With the filter those copies cost 1.3-2.1 s and the queue keeps up
// (docs/engine/netbench_gap.md, "Committed copies"). A copy whose hash the RPC's receipt
// index holds (node/rpc_store.tl rs_tx_by_hash: a committed block's
// transaction, the RPC's ring of blocks) is dropped as it is queued, before
// its recovery job is posted, and before its admission; a block's own
// transaction is refused by the pool's rules anyway, so what admission
// takes and gossips (to tempolang, tempo and zempo peers) is unchanged.
var vg_k_dupf: [u8; 16] = "TL_GOSSIP_DUPF=";
var vg_dupf: u64;              // 1: drop committed copies early (read when the queue comes up)
var vg_n_dup_put: u64;         // dropped as queued: committed
var vg_n_dup_post: u64;        // dropped before their recovery job: committed since queued
var vg_n_dup_adm: u64;         // dropped before admission: committed since posted
var vg_n_dup_ref: u64;         // admitted (tried) and refused, committed: what the filter would drop
var vg_n_dup_job: u64;         // of those, with a recovery worker's job spent on them
var vg_us_new: u64;            // us admitting peers' transactions the pool took
var vg_us_ref: u64;            // us admitting peers' transactions the pool refused
var vg_us_put: u64;            // us queueing peers' batches (node_tx_in in the mempool process)
var vg_cpu_ts: [u8; 16];
var vg_m_dup: [u8; 32] = " dup put/post/adm/ref/job ";
var vg_m_dupus: [u8; 24] = " us new/ref/put ";
var vg_m_cpu: [u8; 16] = " cpu self/fw ";

// 1 when the transaction with hash h32 is in a committed block the RPC
// still holds (its receipt index), with the filter on.
@span(h32, 32) fn vg_committed(h32: u64) -> u64 {
    if vg_dupf == 0 {
        return 0;
    }
    if rs_tx_by_hash(h32) != RS_NONE {
        return 1;
    }
    return 0;
}

// Process pid's CPU time (ms; 0: the calling process), clock_gettime of its
// CPU-time clock (CLOCK_PROCESS_CPUTIME_ID, or the pid's: ~pid << 3 | 2).
@total fn vg_cpu_ms(pid: u64) -> Millis {
    let c = 2;
    if pid != 0 {
        c = (((18446744073709551615 - pid) << 3) | 2) & 4294967295;
    }
    store64(bufaddr(vg_cpu_ts), 0);
    store64(bufaddr(vg_cpu_ts) + 8, 0);
    if syscall6(228, c, bufaddr(vg_cpu_ts), 0, 0, 0, 0) != 0 {
        return 0;
    }
    return wadd(wmul(load64(bufaddr(vg_cpu_ts)), 1000), load64(bufaddr(vg_cpu_ts) + 8) / 1000000);
}

// The front workers' CPU time (ms) this process started (node/rpc_workers.tl rwp_pid).
@total fn vg_fw_cpu_ms() -> Millis {
    let t = 0;
    let s = 0;
    while s < RWP_MAX fuel RWP_MAX {
        if rwp_pid[s] != 0 {
            t = wadd(t, vg_cpu_ms(rwp_pid[s]));
        }
        s = s + 1;
    }
    return t;
}

// Appends transaction p (n bytes) to the batch going out; 1 queued.
fn node_gossip_tx(p: u64, n: u64) -> u64 {
    vt_settle(VtSite.Gossip);         // voter.tl vt_ds
    if vg_g_all == 0 && vg_g_n == 0 {
        return 0;
    }
    // "*" in a committee of one: nobody to send to, so no batch to build
    if vg_g_all == 1 && np_n <= 1 {
        return 0;
    }
    if n == 0 || n > VG_GB_CAP - 30 {
        return 0;
    }
    if vg_gb == 0 {
        let g0 = nd_alloc(VG_GB_CAP);
        vg_gb = g0;
        store8(g0, VG_GB_TAG);
        store8(g0 + 1, 2);
        vg_gbn = 2;
    }
    if vg_gbn > VG_GB_CAP - 28 - n {
        vg_gb_flush();
    }
    if vg_gbn == 2 {
        vg_gbt = sk_now_ms();
    }
    let o = vg_gbn;
    if o > VG_GB_CAP - 28 - n {
        rt_fatal(99);   // vg_gb_flush leaves 2 bytes
    }
    let g = mem_sl(vg_gbp(VG_GB_CAP), VG_GB_CAP, o, 28 + n);
    store64(g, n);
    // the sender the pool recovered (zeros: none), so peers need not
    // recover it to admit the transaction
    if pl_sink_from != 0 {
        mem_copy(g + 8, pl_sink_from, 20);
    } else {
        store64(g + 8, 0);
        store64(g + 16, 0);
        store64(g + 20, 0);
    }
    mem_copy(g + 28, p, n);
    vg_gbn = o + 28 + n;
    vg_n_gout = wadd(vg_n_gout, 1);
    return 1;
}

// The batch buffer's first n bytes.
@trusted("vg_gb is 0 or the VG_GB_CAP-byte block node_gossip_tx allocated (its only assignment); halts on 0 and on n > VG_GB_CAP") @span(return, n) fn vg_gbp(n: u64) -> u64 {
    if vg_gb == 0 || n > VG_GB_CAP { rt_fatal(99); return 0; }
    return vg_gb;
}

// Sends the batch going out, if it holds a transaction.
@total fn vg_gb_flush() -> u64 {
    if vg_gb == 0 || vg_gbn <= 2 {
        return 0;
    }
    let gn = vg_gbn;
    let pk = np_pf_ib(NP_PF_GSEND);
    vg_gossip_send(vg_gbp(gn), gn);
    np_pf_ie(pk, NP_PF_GSEND);
    vg_gbn = 2;
    vg_n_gbout = wadd(vg_n_gbout, 1);
    return 1;
}

// TL_NETPROF: node_tx_in's time on the consensus process's thread, block
// parts (NP_PF_BP) apart from transaction batches and single transactions
// (NP_PF_GRECV).
@span(p, n) fn node_tx_in(p: u64, n: u64) -> u64 {
    if np_pf_on == 0 || spv_role == 2 || n < 2 {
        return vg_tx_in(p, n);
    }
    let b = NP_PF_GRECV;
    let tg = load8(p);
    if tg == BP_TAG {
        b = NP_PF_BP;
    }
    let pk = np_pf_ib(b);
    let r = vg_tx_in(p, n);
    np_pf_ie(pk, b);
    return r;
}

@span(p, n) fn vg_tx_in(p: u64, n: u64) -> u64 {
    vt_settle(VtSite.Txin);           // voter.tl vt_ds
    if n >= 2 && load8(p) == BP_TAG && load8(p + 1) == BP_VER {
        return vg_bp_in(p, n);
    }
    // the mempool process admits peers' transactions (node/spv.tl)
    if spv_role == 1 {
        return spv_gin_put(1, p, n);
    }
    if n >= 2 && load8(p) == VG_GB_TAG && load8(p + 1) == 1 {
        vg_n_gbin = wadd(vg_n_gbin, 1);
        let q = 2;
        let a = 0;
        let it = 0;
        while q <= n && n - q >= 8 && it < 1048576 fuel 1048576 {
            let rest = n - q;
            if rest < 8 {
                px_exit(99);   // the loop's condition
            }
            let m = load64(mem_sl(p, n, q, 8));
            if m == 0 || m > rest - 8 {
                break;
            }
            vg_n_gin = wadd(vg_n_gin, 1);
            a = wadd(a, vg_iq_put(p + (q + 8), m, 0));
            q = q + 8 + m;
            it = it + 1;
        }
        if it == 1048576 && q <= n && n - q >= 8 {
            px_exit(99);   // the old loop's fuel ran out
        }
        return a;
    }
    // version 2: each transaction after the sender its pool recovered
    if n >= 2 && load8(p) == VG_GB_TAG && load8(p + 1) == 2 {
        vg_n_gbin = wadd(vg_n_gbin, 1);
        let t0 = imp_now_us();
        let q = 2;
        let a = 0;
        let it = 0;
        while q <= n && n - q >= 28 && it < 1048576 fuel 1048576 {
            let rest = n - q;
            if rest < 28 {
                px_exit(99);   // the loop's condition
            }
            let m = load64(mem_sl(p, n, q, 8));
            if m == 0 || m > rest - 28 {
                break;
            }
            vg_n_gin = wadd(vg_n_gin, 1);
            a = wadd(a, vg_iq_put(p + (q + 28), m, p + (q + 8)));
            q = q + 28 + m;
            it = it + 1;
        }
        if it == 1048576 && q <= n && n - q >= 28 {
            px_exit(99);   // the old loop's fuel ran out
        }
        vg_us_put = wadd(vg_us_put, wsub(imp_now_us(), t0));
        return a;
    }
    vg_n_gin = wadd(vg_n_gin, 1);
    return vg_iq_put(p, n, 0);
}

// Queues transaction p (n bytes) from a peer for admission: 1 queued, 0
// dropped (the queue is full). Without the RPC pool it goes to the
// mempool at once, as before.
fn vg_iq_put(p: u64, n: u64, from20: u64) -> u64 {
    if vr_on == 0 {
        if mp_on == 1 {
            return mp_add(p, n);
        }
        return 0;
    }
    if n == 0 || n > VG_IQ_CAP / 4 {
        return 0;
    }
    // the RPC holding (node/val_rpc.tl vr_hold_tick): the pool has the
    // next blocks' worth, and the peer that sent this holds it
    if vr_hold == 1 {
        vg_n_iq_shed = wadd(vg_n_iq_shed, 1);
        return 0;
    }
    if vg_iq == 0 {
        vg_iq = bufaddr(vga_iqa);
        vg_seen = bufaddr(vga_seen);
        vg_dupf = imp_env(bufaddr(vg_k_dupf), 15, 1);
    }
    keccak256(p, n, bufaddr(vg_iq_hash));
    let hk = load64(bufaddr(vg_iq_hash));
    let sl = hk % VG_SEEN;
    if mem_ld64(bufaddr(vga_seen), VG_SEEN, sl) == hk {
        vg_n_iq_dup = wadd(vg_n_iq_dup, 1);
        return 0;
    }
    if vg_committed(bufaddr(vg_iq_hash)) == 1 {
        mem_st64(bufaddr(vga_seen), VG_SEEN, sl, hk);
        vg_n_dup_put = wadd(vg_n_dup_put, 1);
        return 0;
    }
    // one the pool holds (its RPC took it first) or a block included is
    // not queued: no recovery job, no admission
    if vr_pool_has(bufaddr(vg_iq_hash)) == 1 || mp_was_included(bufaddr(vg_iq_hash)) == 1 {
        mem_st64(bufaddr(vga_seen), VG_SEEN, sl, hk);
        vg_n_iq_known = wadd(vg_n_iq_known, 1);
        return 0;
    }
    let sz = VG_IQ_HDR + ((n + 7) & 18446744073709551608);
    let t = vg_iq_t;
    let off = t % VG_IQ_CAP;
    let pad = 0;
    if off + sz > VG_IQ_CAP {
        pad = VG_IQ_CAP - off;
    }
    if wsub(wadd(wadd(t, pad), sz), vg_iq_h) > VG_IQ_CAP {
        vg_n_iq_drop = wadd(vg_n_iq_drop, 1);
        return 0;
    }
    if pad > 0 {
        store64(mem_sl(bufaddr(vga_iqa), VG_IQ_CAP, off, 8), VG_IQ_SELF);   // the ring's tail is skipped
        t = wadd(t, pad);
        off = 0;
    }
    let r = mem_sl(bufaddr(vga_iqa), VG_IQ_CAP, off, sz);
    store64(r, n);
    store64(r + 8, 0);
    mem_copy(r + 16, bufaddr(vg_iq_hash), 32);
    store64(r + 56, 0);
    if from20 != 0 {
        mem_copy(bufaddr(vga_from), from20, 20);
        if (load64(bufaddr(vga_from)) | load64(bufaddr(vga_from) + 8) | load64(bufaddr(vga_from) + 12)) != 0 {
            store64(r + 56, 1);
            mem_copy(r + 64, from20, 20);
        }
    }
    mem_copy(r + VG_IQ_HDR, p, n);
    mem_st64(bufaddr(vga_seen), VG_SEEN, sl, hk);
    vg_iq_t = wadd(t, sz);
    vg_iq_n = wadd(vg_iq_n, 1);
    vg_n_iq_in = wadd(vg_n_iq_in, 1);
    if wsub(vg_iq_t, vg_iq_h) > vg_iq_hi {
        vg_iq_hi = wsub(vg_iq_t, vg_iq_h);
    }
    return 1;
}

// The ring offset of the record at byte position vg_iq_cur[0], past a
// wrap marker (vg_iq_cur[0] moved to the record).
var vg_iq_cur: [u64; 1];
var vg_iq_hash: [u8; 32];
fn vg_iq_at() -> u64 {
    let q = vg_iq_cur[0];
    let off = q % VG_IQ_CAP;
    if load64(mem_sl(bufaddr(vga_iqa), VG_IQ_CAP, off, 8)) == VG_IQ_SELF {
        vg_iq_cur[0] = wadd(q, VG_IQ_CAP - off);
        return 0;
    }
    return off;
}

// 1 when a transaction with hash h32 was queued lately (devp2p's
// announcements: not asked for again).
fn vg_iq_seen(h32: u64) -> u64 {
    if vg_seen == 0 {
        return 0;
    }
    mem_copy(bufaddr(vga_wd), h32, 8);
    let hk = load64(bufaddr(vga_wd));
    if mem_ld64(bufaddr(vga_seen), VG_SEEN, hk % VG_SEEN) == hk {
        return 1;
    }
    return 0;
}

// Posts queued transactions to the recovery workers, up to VG_IQ_AHEAD
// ahead of admission and while the ring has a free job.
fn vg_iq_post() -> u64 {
    if rcw_n == 0 || rcw_ro == 1 {
        return 0;
    }
    while vg_iq_p < vg_iq_t && vg_iq_np < VG_IQ_AHEAD fuel VG_IQ_AHEAD {
        vg_iq_cur[0] = vg_iq_p;
        let off = vg_iq_at();
        let q = vg_iq_cur[0];
        let iq = vgb_iq();
        let r = mem_sl(iq, VG_IQ_CAP, off, VG_IQ_HDR);
        let n = load64(r);
        if n > VG_IQ_CAP { rt_fatal(99); return 0; }   // vg_iq_put queues n + VG_IQ_HDR <= VG_IQ_CAP
        let jp = VG_IQ_SELF;
        // committed since it was queued: no job, dropped at admission
        let stale = vg_committed(mem_sl(r, VG_IQ_HDR, 16, 32));
        if stale == 1 {
            store64(r + 56, 2);
            vg_n_dup_post = wadd(vg_n_dup_post, 1);
        }
        if stale == 0 && n <= RCW_PAY {
            let pos = rcw_post;
            let j = rcw_job(pos);
            if pos >= RCW_N && load64(j + 8) != wadd(pos - RCW_N, 1) {
                vt_n_rcw_full = wadd(vt_n_rcw_full, 1);
                return 0;               // no free job: later
            }
            store64(j + 8, 0);
            rlp_copy(mem_sl(j, RCW_SZ, RCW_HDR, n), mem_sl(iq, VG_IQ_CAP, wadd(off, VG_IQ_HDR), n), n);
            store64(j + 16, n);
            rlp_copy(mem_sl(j, RCW_SZ, 96, 32), mem_sl(r, VG_IQ_HDR, 16, 32), 32);
            store64(j, wadd(pos, 1));
            rcw_post = wadd(pos, 1);
            vt_n_rcw_post = wadd(vt_n_rcw_post, 1);
            jp = wadd(pos, 1);
        }
        store64(r + 8, jp);
        store64(r + 48, imp_now_ms());
        vg_iq_p = wadd(q, VG_IQ_HDR + ((n + 7) & 18446744073709551608));
        vg_iq_np = vg_iq_np + 1;
    }
    return 0;
}

// Admits queued transactions whose senders are recovered, until the clock
// passes end (us) or the next one's worker is not done: the count.
fn vg_iq_admit(end: u64) -> u64 {
    let k = 0;
    while vg_iq_h < vg_iq_t && k < 1048576 fuel 1048576 {
        vg_iq_cur[0] = vg_iq_h;
        let off = vg_iq_at();
        let q = vg_iq_cur[0];
        let iq = vgb_iq();
        let r = mem_sl(iq, VG_IQ_CAP, off, VG_IQ_HDR);
        let n = load64(r);
        if n > VG_IQ_CAP { rt_fatal(99); return 0; }   // vg_iq_put queues n + VG_IQ_HDR <= VG_IQ_CAP
        let jp = load64(r + 8);
        if jp == 0 && rcw_n != 0 {
            return k;                   // not posted yet (no free job)
        }
        let posted = 0;
        if q < vg_iq_p {
            posted = 1;
        }
        // one a block committed since it was queued is not admitted
        if load64(r + 56) == 2 {
            vg_n_iq_known = wadd(vg_n_iq_known, 1);
        } else if mp_was_included(mem_sl(r, VG_IQ_HDR, 16, 32)) == 1 {
            vg_n_iq_known = wadd(vg_n_iq_known, 1);
        } else if vg_committed(mem_sl(r, VG_IQ_HDR, 16, 32)) == 1 {
            vg_n_iq_known = wadd(vg_n_iq_known, 1);
            vg_n_dup_adm = wadd(vg_n_dup_adm, 1);
        } else {
            let use = 0;
            let claim = 0;
            let cjp = 0;
            if jp != 0 && jp != VG_IQ_SELF {
                let j = rcw_job(jp - 1);
                if load64(j) == jp {
                    if load64(j + 8) == jp {
                        use = jp;
                    } else if imp_now_ms() < wadd(load64(r + 48), VG_IQ_WAIT_MS) {
                        return k;       // its worker is on it
                    } else {
                        vg_n_iq_late = wadd(vg_n_iq_late, 1);
                        // late: the peer's sender rather than a recovery
                        // here; the job, done later, gives the builder its own
                        if load64(r + 56) == 1 {
                            claim = 1;
                            cjp = jp;
                        }
                    }
                }
            } else if load64(r + 56) == 1 {
                claim = 1;
            }
            if claim == 1 {
                vg_n_iq_claim = wadd(vg_n_iq_claim, 1);
                vr_claim20 = mem_sl(r, VG_IQ_HDR, 64, 20);
                vr_claim_jp = cjp;
            } else if use == 0 {
                vg_n_iq_self = wadd(vg_n_iq_self, 1);
            }
            let ta = imp_now_us();
            let took = vr_gossip_in_job(mem_sl(iq, VG_IQ_CAP, wadd(off, VG_IQ_HDR), n), n, use);
            let tb = imp_now_us();
            if took == 1 {
                vg_n_gnew = wadd(vg_n_gnew, 1);
                vg_us_new = wadd(vg_us_new, wsub(tb, ta));
            } else {
                vg_us_ref = wadd(vg_us_ref, wsub(tb, ta));
                // refused: a committed block's (what the filter drops when on)
                if rs_tx_by_hash(mem_sl(r, VG_IQ_HDR, 16, 32)) != RS_NONE {
                    vg_n_dup_ref = wadd(vg_n_dup_ref, 1);
                    if use != 0 || cjp != 0 {
                        vg_n_dup_job = wadd(vg_n_dup_job, 1);
                    }
                }
            }
            vr_claim20 = 0;
            vr_claim_jp = 0;
            vg_n_iq_adm = wadd(vg_n_iq_adm, 1);
        }
        vg_iq_h = wadd(q, VG_IQ_HDR + ((n + 7) & 18446744073709551608));
        if vg_iq_p < vg_iq_h {
            vg_iq_p = vg_iq_h;
        }
        vg_iq_n = wsub(vg_iq_n, 1);
        if posted == 1 {
            if vg_iq_np == 0 { rt_fatal(99); return k; }   // a posted record is counted in vg_iq_np
            vg_iq_np = vg_iq_np - 1;
        }
        k = k + 1;
        if (k & 3) == 0 && imp_now_us() >= end {
            return k;
        }
    }
    return k;
}

// Between the validator's network polls when no consensus message waits
// (drivers/sx_validator.tl): the intake queue and the RPC's requests, for
// about VG_IN_US (the queue half of it first, the RPC at least one
// request). Returns the RPC's busy level (node/val_rpc.tl vr_poll_until).
@run(report) fn node_intake(now: u64) -> u64 {
    vt_settle(VtSite.Intake);         // voter.tl vt_ds
    vg_inf_pub();
    if spv_role == 1 {
        return spv_pump(now);
    }
    let t0 = imp_now_us();
    let end = wadd(t0, VG_IN_US);
    if vg_iq_n > 0 {
        vg_iq_post();
        vg_iq_admit(wadd(t0, VG_IN_US / 2));
    }
    let t1 = imp_now_us();
    vg_in_hot = vr_poll_until(end);
    if wsub(imp_now_us(), t1) > vg_in_rpc_max {
        vg_in_rpc_max = wsub(imp_now_us(), t1);
    }
    if vg_iq_n > 0 && imp_now_us() < end {
        vg_iq_post();
        vg_iq_admit(end);
    }
    vg_iq_post();
    // xe's intake (STATE_FILES=xe): the front workers' records admitted
    // (src-tl/xe/xe_in.tl xin_drain)
    if FW_XE == 1 {
        // hot (the validator's 1 ms poll) for VR_HOT_MS after a drain that
        // found records, as vr_poll_until keeps the RPC's: a drain that
        // finds none between a client's answers and its next requests
        // would otherwise leave them for the idle 20 ms poll
        if xin_drain() > 0 {
            vg_xe_hot = wadd(imp_now_ms(), VR_HOT_MS);
        }
        if vg_in_hot == 0 && imp_now_ms() < vg_xe_hot {
            vg_in_hot = 1;
        }
    }
    let d = wsub(imp_now_us(), t0);
    if d > vg_in_max {
        vg_in_max = d;
    }
    if d > 2 * VG_IN_US {
        vg_n_in_slow = wadd(vg_n_in_slow, 1);
    }
    return vg_in_hot;
}

// The intake queue's VG_IQ_CAP bytes (vga_iqa, which vg_iq points to once
// the queue is up); halts before that.
@span(return, VG_IQ_CAP) fn vgb_iq() -> u64 {
    if vg_iq == 0 { rt_fatal(99); }
    return bufaddr(vga_iqa);
}



var vg_m_rpcw: [u8; 8] = " rpcw ";
var vg_m_gskip: [u8; 8] = " gskip ";
var vg_m_hold: [u8; 40] = " hold n/ms/req/req_ms/shed/drop ";
// The RPC pool (node/rpc_pool.tl) on the stats line: its pending and queued
// entries (of which gossiped in), refusals for want of room and at the
// sender's queued cap, entries evicted from pending and queued, pending
// entries demoted by an eviction before them, and eviction scans.
var vg_m_pool: [u8; 64] = " rpool pend/queued/gossip/full/acct/evp/evq/cut/trim/shed ";
@total fn vg_pool_stats() -> u64 {
    if vr_on == 0 || pl_ready == 0 {
        return 0;
    }
    na_eputs(vg_m_pool, 56);
    na_enum(wadd(pl_cn[2], pl_cn[3]));
    na_eput(47);
    na_enum(wadd(pl_cn[4], pl_cn[5]));
    na_eput(47);
    na_enum(wadd(pl_cn[2], pl_cn[4]));
    na_eput(47);
    na_enum(pl_n_full);
    na_eput(47);
    na_enum(pl_n_acct);
    na_eput(47);
    na_enum(pl_n_evp);
    na_eput(47);
    na_enum(pl_n_evq);
    na_eput(47);
    na_enum(pl_n_cut);
    na_eput(47);
    na_enum(pl_n_trim);
    na_eput(47);
    na_enum(pl_n_shed);
    return 0;
}

@total fn vg_in_stats() -> u64 {
    if (vg_n_iq_in | vg_n_gbout | vr_n_req) == 0 {
        return 0;
    }
    na_eputs(vg_m_in, 128);
    na_enum(vg_iq_n);
    na_eput(47);
    na_enum(vg_iq_hi);
    na_eput(47);
    na_enum(vg_n_iq_in);
    na_eput(47);
    na_enum(vg_n_iq_dup);
    na_eput(47);
    na_enum(vg_n_iq_drop);
    na_eput(47);
    na_enum(vg_n_iq_adm);
    na_eput(47);
    na_enum(vg_n_iq_self);
    na_eput(47);
    na_enum(vg_n_iq_late);
    na_eput(47);
    na_enum(vg_n_gnew);
    na_eput(47);
    na_enum(vg_n_gbout);
    na_eput(47);
    na_enum(vg_n_gbin);
    na_eput(47);
    na_enum(vg_n_in_slow);
    na_eput(47);
    na_enum(vg_in_max);
    na_eput(47);
    na_enum(vg_in_rpc_max);
    na_eput(47);
    na_enum(vg_n_iq_known);
    na_eput(47);
    na_enum(vr_n_reoffer);
    na_eput(47);
    na_enum(vg_n_iq_claim);
    na_eput(47);
    na_enum(pl_n_gfull);
    na_eput(47);
    na_enum(pl_n_glow);
    na_eput(47);
    na_enum(pl_n_gother);
    // node/val_rpc.tl's front workers: " rpcw <workers>/<calls admitted
    // from their rings>/<with their sender>/<ms vr_poll and vr_poll_until
    // spent, front workers or not>"
    na_eputs(vg_m_rpcw, 8);
    na_enum(vr_fr_n);
    na_eput(47);
    na_enum(vr_n_fr);
    na_eput(47);
    na_enum(vr_n_fr_rec);
    na_eput(47);
    na_enum(vr_rpc_us / 1000);
    na_eputs(bufaddr(vg_m_gskip), 8);
    na_enum(vr_n_gskip);
    na_eputs(bufaddr(vg_m_hold), 40);
    na_enum(vr_n_hold);
    na_eput(47);
    na_enum(vr_hold_msv);
    na_eput(47);
    na_enum(vr_hreq);
    na_eput(47);
    na_enum(vr_hreq_ms);
    na_eput(47);
    na_enum(vr_hshed);
    na_eput(47);
    na_enum(vg_n_iq_shed);
    na_eputs(bufaddr(vg_m_dup), 32);
    na_enum(vg_n_dup_put);
    na_eput(47);
    na_enum(vg_n_dup_post);
    na_eput(47);
    na_enum(vg_n_dup_adm);
    na_eput(47);
    na_enum(vg_n_dup_ref);
    na_eput(47);
    na_enum(vg_n_dup_job);
    na_eputs(bufaddr(vg_m_dupus), 24);
    na_enum(vg_us_new / 1000);
    na_eput(47);
    na_enum(vg_us_ref / 1000);
    na_eput(47);
    na_enum(vg_us_put / 1000);
    na_eputs(bufaddr(vg_m_cpu), 16);
    na_enum(vg_cpu_ms(0));
    na_eput(47);
    na_enum(vg_fw_cpu_ms());
    vg_in_max = 0;
    vg_in_rpc_max = 0;
    vg_iq_hi = 0;
    return 0;
}

// --- block parts (TL_BP: channel 6, tempolang peers only; net/bparts.tl) ----------
//
// Streamed execution's transport: a leader's block goes to its gossip peers
// (the "G" lines: tempolang validators only, as tempo and zempo drop channel
// 6) as parts, each its own channel 6 message (net/bparts.tl has the
// format): part 0 the env (everything before the first transaction:
// epoch, view, parent view, parent digest, number, timestamp, gas limit,
// base fee, fee recipient, extra data, the consensus context's leader key)
// and a first batch, then batches of BP_TXS transactions or BP_BYTES bytes,
// whichever comes first, in execution order; the final part carries the
// header digest of the channel 3 proposal to come and the transaction
// count. Channel 3's block is unchanged.
//
// The node input's "I <mode>" (scripts/harness/tempo writes it from TL_BP):
//   0 / no line  off: nothing is sent, received parts are only counted
//   1  the proposer's build emits parts as it executes (node/pr_bp.tl,
//      from node/propose.tl pr_end and node/import.tl's loop: vg_bp_open,
//      vg_bp_emit per executed batch, vg_bp_close with the sealed block's
//      digest, vg_bp_abort on a retry or a build that is thrown away), on
//      the validator's own thread only (a speculative or forked child's
//      build sends nothing: that block goes on channel 3 alone)
//   2  test: node_propose sends its finished block's parts right after the
//      build, before the channel 3 broadcast
// In 1 and 2 the receiver checks that the parts' transactions, env and
// digest equal the channel 3 block's ("bp match/mismatch").
// The receiver (any mode but 0) takes parts only from the view's leader,
// strictly in order (net/bparts.tl bp_seq): a gap, a duplicate or a part
// out of order, a non-leader's, a malformed one or BP_TMO_MS without a part
// once the node is in the stream's view aborts the stream at once
// (vgb_sx_abort). It keeps two streams (net/bparts.tl's slots): the node's
// view's and the next view's, so a leader's stream of view v + 1 (built
// while v is being notarized) opens beside v's, whose block may not have
// come yet, and waits for the node to enter v + 1 before it can time out
// (vg_bp_view reads the node's view, sx_view[0], each part and idle pass);
// part 0 of any other view is dropped. A stream whose part 0 came before
// its view's leader was known is confirmed or aborted once it is
// (vgb_bp_conf). When the view's channel 3 block arrives (node_block), a
// stream that ended with its digest is a hit, else a miss (an open stream
// is aborted: BpWhy.Block); an ended stream also goes when its view is
// finalized or BP_KEEP_MS after it. With TL_RX3=1 each block
// whose stream ended prints "node: bp rx3 view=<v> p0_us=<us> fin_us=<us>
// hit=<0|1> txs=<n> parts=<k>": from part 0's arrival and from the final
// part's to the block's (its record read whole, net/peers.tl np_rx3_done;
// each as this loop read it, so parts that came while it was busy with
// another block count from then), the stream's transactions and parts (an
// empty block's one part is its final part: p0_us ~ fin_us).
const VG_BP_SCAP = 2097152;      // a part going out: a batch, one more large transaction, the env
const VG_BP_RCAP = 9437184;      // the stream's transactions kept (TL_BP=1, 2): a block's 8 MiB and their lengths
const VG_BP_ECAP = 65668;        // BP_ENV + BP_XMAX
const VG_BP_RCAP2 = 18874368;    // VG_BP_RCAP per slot (BP_NS)
const VG_BP_ECAP2 = 131336;      // VG_BP_ECAP per slot (BP_NS)
var vg_bp: u64;                  // the mode
var vg_bp_pid: u64;              // the validator's process (parts leave only from it)
var vga_bp_tx: [u8; VG_BP_SCAP];
var vga_bp_env: [u8; 136];       // the stream going out: its env record (BP_ENV)
var vga_bp_sx: [u8; 65536];      // and extra data (BP_XMAX)
var vg_bp_xn: u64;
var vg_bp_son: u64;              // 1: a stream is going out
var vg_bp_sep: u64;              // its epoch and view
var vg_bp_sv: u64;
var vg_bp_si: u64;               // the part being filled: its index,
var vg_bp_so: u64;               // where its next record goes,
var vg_bp_sk: u64;               // its transactions and
var vg_bp_sb: u64;               // their bytes
var vg_bp_stot: u64;             // the stream's transactions so far
var vga_bp_z32: [u8; 32];        // no digest (a part that is not final)
var vga_bp_k32: [u8; 32];        // the view leader's key
// The streams received, per slot (net/bparts.tl's BP_NS: slot s's at
// s * VG_BP_ECAP, s * VG_BP_RCAP):
var vga_bp_renv: [u8; VG_BP_ECAP2];  // their env records and extra data
var vg_bp_renvn: [u64; BP_NS];
var vga_bp_rx: [u8; VG_BP_RCAP2];    // TL_BP=1, 2: their transactions' records as received
var vg_bp_rxn: [u64; BP_NS];
var vg_bp_rxk: [u64; BP_NS];
var vg_bp_rxbad: [u64; BP_NS];   // 1: they did not fit
var vg_bp_t0: [u64; BP_NS];      // part 0's arrival (us)
var vg_bp_tf: [u64; BP_NS];      // the final part's
var vg_bp_cv: u64;               // the last view whose channel 3 block was counted, + 1
var vga_bp_penv: [u8; 136];      // vgb_bp_parse: the block's env record,
var vg_bp_pep: u64;              // its consensus context's epoch and view,
var vg_bp_pv: u64;
var vg_bp_pxo: u64;              // its extra data (offset, length) and
var vg_bp_pxn: u64;
var vg_bp_pto: u64;              // its transaction list's payload (offsets)
var vg_bp_pte: u64;
var vg_n_bp_sent: u64;           // parts sent
var vg_n_bp_sbytes: u64;         // their bytes (once, not per peer)
var vg_n_bp_in: u64;             // parts received
var vg_n_bp_end: u64;            // streams ended (final part placed)
var vg_n_bp_hit: u64;            // channel 3 blocks whose stream ended with their digest
var vg_n_bp_miss: u64;           // ... with none
var vg_n_bp_match: u64;          // TL_BP=1, 2: ended streams equal to their block
var vg_n_bp_mism: u64;           // ... not
var vg_n_bp_drop: u64;           // parts dropped (stale, or bad with no stream open)
var vg_n_bp_ab: [u64; 10];       // streams aborted, by reason (net/bparts.tl BP_R_*)
var vg_n_bp_nopen: u64;          // streams opened before the node entered their view (the next view's)
var vg_n_bp_nhit: u64;           // ... hits among them
var vg_n_bp_vdrop: u64;          // part 0s dropped: neither the node's view nor the next (BpWhy.View)
var vg_m_bp: [u8; 72] = " bp sent/bytes/in/end/hit/miss/match/mismatch/drop ";
var vg_m_bpa: [u8; 80] = " bp aborts malformed/leader/order/timeout/newer/peer/count/block/verify ";
var vg_m_bpn: [u8; 32] = " bp next open/hit/viewdrop ";
var vg_m_bpr: [u8; 24] = "node: bp rx3 view=";
var vg_m_bpr0: [u8; 8] = " p0_us=";
var vg_m_bprf: [u8; 8] = " fin_us=";
var vg_m_bprh: [u8; 8] = " hit=";
var vg_m_bprt: [u8; 8] = " txs=";
var vg_m_bprp: [u8; 8] = " parts=";

// "I <mode>": 0, 1 or 2 (anything else is off).
@total fn vg_bp_mode(m: u64) -> u64 {
    vg_bp_pid = nd_getpid();
    if m > 2 {
        return 0;
    }
    return m;
}

// The stats line's block-parts fields.
fn vg_bp_stats() -> u64 {
    if vg_bp == 0 && vg_n_bp_in == 0 {
        return 0;
    }
    na_eputs(bufaddr(vg_m_bp), 52);
    na_enum(vg_n_bp_sent);
    na_eput(47);
    na_enum(vg_n_bp_sbytes);
    na_eput(47);
    na_enum(vg_n_bp_in);
    na_eput(47);
    na_enum(vg_n_bp_end);
    na_eput(47);
    na_enum(vg_n_bp_hit);
    na_eput(47);
    na_enum(vg_n_bp_miss);
    na_eput(47);
    na_enum(vg_n_bp_match);
    na_eput(47);
    na_enum(vg_n_bp_mism);
    na_eput(47);
    na_enum(vg_n_bp_drop);
    na_eputs(bufaddr(vg_m_bpa), 72);
    let r = 1;
    while r < BP_NR fuel BP_NR {
        if r > 1 {
            na_eput(47);
        }
        na_enum(vg_n_bp_ab[r]);
        r = r + 1;
    }
    pb_stats();
    na_eputs(bufaddr(vg_m_bpn), 27);
    na_enum(vg_n_bp_nopen);
    na_eput(47);
    na_enum(vg_n_bp_nhit);
    na_eput(47);
    na_enum(vg_n_bp_vdrop);
    return 0;
}

// ---- sending ----

// A stream going out for view (epoch), its env record and extra data
// (vg_bp_xn bytes) in place: part 0 starts filling. A stream still going
// out is aborted first.
fn vgb_bp_start(epoch: Epoch, view: View) -> u64 {
    if vg_bp_son == 1 {
        vg_bp_abort();
    }
    if vg_bp_xn > BP_XMAX {
        return 0;
    }
    vg_bp_son = 1;
    vg_bp_sep = epoch;
    vg_bp_sv = view;
    vg_bp_si = 0;
    vg_bp_so = bp_tx_at(0, vg_bp_xn);
    vg_bp_sk = 0;
    vg_bp_sb = 0;
    vg_bp_stot = 0;
    return 1;
}

// Sends the part being filled (final: with digest d and the stream's
// count) to the gossip peers; 1 sent.
// Budget: today's static bound, ratchets down (one block part to the gossip peers).
@insns(126867593979)
@span(d, 32) fn vgb_bp_flush(fin: u64, d: u64) -> u64 {
    let fl = 0;
    if fin == 1 {
        fl = BP_F_FINAL;
    }
    let xn = vg_bp_xn;
    if xn > BP_XMAX {
        return 0;
    }
    let b = bufaddr(vga_bp_tx);
    let n = bp_put_part(b, VG_BP_SCAP, vg_bp_so, fl, vg_bp_sep, vg_bp_sv, vg_bp_si, bufaddr(vga_bp_env), bufaddr(vga_bp_sx), xn, vg_bp_sk, d, vg_bp_stot);
    if n == 0 || n > VG_BP_SCAP {
        return 0;
    }
    vg_gossip_send(mem_sl(b, VG_BP_SCAP, 0, n), n);
    vg_n_bp_sent = wadd(vg_n_bp_sent, 1);
    vg_n_bp_sbytes = wadd(vg_n_bp_sbytes, n);
    vg_bp_si = wadd(vg_bp_si, 1);
    vg_bp_so = bp_tx_at(1, 0);
    vg_bp_sk = 0;
    vg_bp_sb = 0;
    return 1;
}

// Appends one executed transaction (raw bytes t, m of them: a typed one's
// type byte and payload, a legacy one's RLP list) to the stream going out,
// sending the part first when it holds BP_TXS transactions or this one
// would take it past BP_BYTES. 1 appended; 0 none going out, or the stream
// was aborted (a transaction that fits no part).
fn vg_bp_put(t: u64, m: u64) -> u64 {
    if vg_bp_son == 0 {
        return 0;
    }
    if vg_bp_sk >= BP_TXS || (vg_bp_sk > 0 && wadd(vg_bp_sb, m) > BP_BYTES) {
        let pk = np_pf_ib(NP_PF_BP);
        let fr = vgb_bp_flush(0, bufaddr(vga_bp_z32));
        np_pf_ie(pk, NP_PF_BP);
        if fr == 0 {
            vg_bp_abort();
            return 0;
        }
    }
    let o = vg_bp_so;
    if m == 0 || t == 0 || o > VG_BP_SCAP {
        vg_bp_abort();
        return 0;
    }
    let r = VG_BP_SCAP - o;
    if r < BP_FIN + 8 || m > r - (BP_FIN + 8) {
        vg_bp_abort();
        return 0;
    }
    let b = bufaddr(vga_bp_tx);
    store64(mem_sl(b, VG_BP_SCAP, o, 8), m);
    mem_copy(mem_sl(b, VG_BP_SCAP, o + 8, m), t, m);
    vg_bp_so = o + 8 + m;
    vg_bp_sk = wadd(vg_bp_sk, 1);
    vg_bp_sb = wadd(vg_bp_sb, m);
    vg_bp_stot = wadd(vg_bp_stot, 1);
    return 1;
}

// TL_BP=1, the build's hooks (node/propose.tl, on the validator's own
// thread: a forked build child must not send, as the peers' sealed streams
// are this process's):
//   vg_bp_open(view, ts_ms)  before the first transaction executes, once the
//     build's parent is loaded (imp_p_*) and the glue set its context
//     (vt_ctx_*, vt_fee_recipient, vt_extra): the env as pr_block writes
//     the header (number imp_p_number + 1, timestamp ts_ms, gas limit
//     imp_p_gas_limit, base fee imp_next_base_fee(ts_ms / 1000)). 1 opened.
//   vg_bp_emit(k0, k1)  pr_sel[k0..k1) executed (in that order); those
//     the build left out (imp_skip[k] = 1) are not sent.
//   vg_bp_put(t, m)  one executed transaction's raw bytes, instead.
//   vg_bp_close(digest)  the block sealed with exactly what was emitted.
//   vg_bp_abort()  the build cut or threw away what was emitted (a rebuild
//     opens a new stream; the peers drop the old one on its abort part).
fn vg_bp_open(view: View, ts_ms: Millis) -> u64 {
    if vg_bp != 1 || vg_inrun == 0 || nd_getpid() != vg_bp_pid {
        return 0;
    }
    let x = vgb_bp_env(bufaddr(vga_bp_env), bufaddr(vga_bp_sx), ts_ms);
    if x == 0 || x > BP_XMAX + 1 {
        return 0;
    }
    vg_bp_xn = x - 1;
    return vgb_bp_start(vt_ctx_epoch, view);
}

// The build's env record at env (BP_ENV bytes of 136) and its extra data at
// sx (BP_XMAX bytes), as vg_bp_open sends them (node/pr_bp.tl pb_xstart:
// into the speculative child's mapping): the extra data's length + 1, 0
// when the build's context lacks them.
@span(env, 136, sx, BP_XMAX) fn vgb_bp_env(env: u64, sx: u64, ts_ms: u64) -> u64 {
    let xn = vt_extra_n;
    if xn > BP_XMAX || vt_fee_recipient == 0 || imp_p_hash == 0 || (xn > 0 && vt_extra == 0) {
        return 0;
    }
    store64(env, vt_ctx_pview);
    store64(env + 8, wadd(imp_p_number, 1));
    store64(env + 16, ts_ms);
    store64(env + 24, imp_p_gas_limit);
    store64(env + 32, imp_next_base_fee(ts_ms / 1000));
    mem_copy(env + 40, imp_p_hash, 32);
    mem_copy(env + 72, bufaddr(vt_ctx_leader), 32);
    mem_copy(env + 104, vt_fee_recipient, 20);
    store64(env + 124, xn);
    if xn > 0 {
        mem_copy(mem_sl(sx, BP_XMAX, 0, xn), vt_extra, xn);
    }
    return xn + 1;
}

fn vg_bp_emit(k0: u64, k1: u64) -> u64 {
    if vg_bp_son == 0 {
        return 0;
    }
    let k = k0;
    while k < k1 && k < pr_nsel && k < PR_MAXTX fuel PR_MAXTX {
        let s = pr_sel[k];
        let left = 0;
        if imp_n_skip > 0 && k < IMP_MAX_TX && load8(imp_skip_m() + k) == 1 {
            left = 1;
        }
        if left == 0 && s < MP_N {
            if vg_bp_put(mp_raw[s], mp_len[s]) == 0 {
                return 0;
            }
        }
        k = k + 1;
    }
    return 1;
}

@span(d, 32) fn vg_bp_close(d: u64) -> u64 {
    if vg_bp_son == 0 {
        return 0;
    }
    let pk = np_pf_ib(NP_PF_BP);
    let r = vgb_bp_flush(1, d);
    np_pf_ie(pk, NP_PF_BP);
    vg_bp_son = 0;
    return r;
}

// An abort part for the ended stream of view (epoch) whose final part
// went out at index idx - 1 (node/pr_bp.tl pb_sp_drop: its speculative
// block is not proposed): its peers drop it. Its own buffer, so a stream
// filling vga_bp_tx is untouched. 1 sent.
var vga_bp_ab: [u8; 32];
fn vg_bp_unsend(epoch: Epoch, view: View, idx: u64) -> u64 {
    if vg_bp != 1 || nd_getpid() != vg_bp_pid {
        return 0;
    }
    let b = bufaddr(vga_bp_ab);
    let n = bp_put_abort(b, 32, epoch, view, idx);
    if n == 0 || n > 32 {
        return 0;
    }
    vg_gossip_send(mem_sl(b, 32, 0, n), n);
    vg_n_bp_sent = wadd(vg_n_bp_sent, 1);
    vg_n_bp_sbytes = wadd(vg_n_bp_sbytes, n);
    return 1;
}

fn vg_bp_abort() -> u64 {
    if vg_bp_son == 0 {
        return 0;
    }
    vg_bp_son = 0;
    if vg_bp_si == 0 {
        return 0;                    // nothing went out
    }
    let b = bufaddr(vga_bp_tx);
    let n = bp_put_abort(b, VG_BP_SCAP, vg_bp_sep, vg_bp_sv, vg_bp_si);
    let pk = np_pf_ib(NP_PF_BP);
    vg_gossip_send(mem_sl(b, VG_BP_SCAP, 0, n), n);
    np_pf_ie(pk, NP_PF_BP);
    vg_n_bp_sent = wadd(vg_n_bp_sent, 1);
    vg_n_bp_sbytes = wadd(vg_n_bp_sbytes, n);
    return 1;
}

// The block b (n bytes, channel 3's RLP) into vga_bp_penv and vg_bp_p*: its
// env record as part 0 carries it, its consensus context's epoch and view,
// its extra data and its transaction list. 1 ok, 0 not a block with a
// consensus context.
@span(b, n) fn vgb_bp_parse(b: u64, n: u64) -> u64 {
    let lim = b + n;
    if rlp_list(b, lim) != 0 {
        return 0;
    }
    let bl = rd_end;
    let hs = rd_off;
    if rlp_list(hs, bl) != 0 {
        return 0;
    }
    let he = rd_end;
    let p = rd_off;
    // the general and shared gas limits, the timestamp's milliseconds
    if rlp_uint(p, he, 32) != 0 {
        return 0;
    }
    p = rd_end;
    if rlp_uint(p, he, 32) != 0 {
        return 0;
    }
    p = rd_end;
    if rlp_u64(p, he) != 0 {
        return 0;
    }
    let ms = rd_val;
    p = rd_end;
    if rlp_list(p, he) != 0 {
        return 0;
    }
    let ie = rd_end;
    let q = rd_off;
    let env = bufaddr(vga_bp_penv);
    if rlp_fixed(q, ie, 32) != 0 {
        return 0;
    }
    mem_copy(env + 40, rd_off, 32);           // parent
    q = rd_end;
    if rlp_fixed(q, ie, 32) != 0 {
        return 0;
    }
    q = rd_end;                               // ommers hash
    if rlp_fixed(q, ie, 20) != 0 {
        return 0;
    }
    mem_copy(env + 104, rd_off, 20);          // fee recipient
    q = rd_end;
    let f = 0;
    while f < 3 fuel 3 {                      // state, transactions, receipts roots
        if rlp_fixed(q, ie, 32) != 0 {
            return 0;
        }
        q = rd_end;
        f = f + 1;
    }
    if rlp_fixed(q, ie, 256) != 0 {
        return 0;
    }
    q = rd_end;                               // logs bloom
    if rlp_uint(q, ie, 32) != 0 {
        return 0;
    }
    q = rd_end;                               // difficulty
    if rlp_u64(q, ie) != 0 {
        return 0;
    }
    store64(env + 8, rd_val);                 // number
    q = rd_end;
    if rlp_u64(q, ie) != 0 {
        return 0;
    }
    store64(env + 24, rd_val);                // gas limit
    q = rd_end;
    if rlp_u64(q, ie) != 0 {
        return 0;
    }
    q = rd_end;                               // gas used
    if rlp_u64(q, ie) != 0 {
        return 0;
    }
    store64(env + 16, wadd(wmul(rd_val, 1000), ms));   // timestamp (ms)
    q = rd_end;
    if rlp_str(q, ie) != 0 || rd_len > BP_XMAX || rd_off < b {
        return 0;
    }
    vg_bp_pxo = rd_off - b;                   // extra data
    vg_bp_pxn = rd_len;
    store64(env + 124, rd_len);
    q = rd_end;
    if rlp_fixed(q, ie, 32) != 0 {
        return 0;
    }
    q = rd_end;                               // mix hash
    if rlp_fixed(q, ie, 8) != 0 {
        return 0;
    }
    q = rd_end;                               // nonce
    if rlp_u64(q, ie) != 0 {
        return 0;
    }
    store64(env + 32, rd_val);                // base fee
    // the consensus context: epoch, view, parent view, leader
    if rlp_list(ie, he) != 0 {
        return 0;
    }
    let ce = rd_end;
    let c = rd_off;
    if rlp_u64(c, ce) != 0 {
        return 0;
    }
    vg_bp_pep = rd_val;
    c = rd_end;
    if rlp_u64(c, ce) != 0 {
        return 0;
    }
    vg_bp_pv = rd_val;
    c = rd_end;
    if rlp_u64(c, ce) != 0 {
        return 0;
    }
    store64(env, rd_val);                     // parent view
    c = rd_end;
    if rlp_fixed(c, ce, 32) != 0 {
        return 0;
    }
    mem_copy(env + 72, rd_off, 32);           // leader
    // the transactions
    if rlp_list(he, bl) != 0 {
        return 0;
    }
    let to = rd_off;
    let te = rd_end;
    if to < b || te < b || te < to {
        return 0;
    }
    vg_bp_pto = to - b;
    vg_bp_pte = te - b;
    return 1;
}

// The transaction item at offset q of block b (n bytes) whose list ends at
// offset e: its raw bytes at offset vg_bp_it, vg_bp_itn of them (a legacy
// one's whole RLP list, a typed one's string payload). The next item's
// offset, or 0 when it is malformed.
var vg_bp_it: u64;
var vg_bp_itn: u64;
// Budget: today's static bound, ratchets down (one transaction's length header).
@insns(268)
@span(b, n) fn vgb_bp_item(b: u64, n: u64, q: u64, e: u64) -> u64 {
    if e > n || q >= e {
        return 0;
    }
    let bq = b + q;
    let be = b + e;
    if rlp_hdr(bq, be) != 0 {
        return 0;
    }
    let ro = rd_off;
    let re = rd_end;
    if ro < b || re < b || ro < bq || re <= bq || re > be || ro > re {
        return 0;
    }
    let next = re - b;
    if next <= q {
        return 0;
    }
    if rd_list == 1 {
        vg_bp_it = q;
        vg_bp_itn = next - q;
    } else {
        vg_bp_it = ro - b;
        vg_bp_itn = re - ro;
    }
    return next;
}

// TL_BP=2: the finished block b (n bytes, digest d) sent as parts.
@span(d, 32, b, n) fn vg_bp_send_blk(d: u64, b: u64, n: u64) -> u64 {
    if vg_bp != 2 || vgb_bp_parse(b, n) == 0 {
        return 0;
    }
    let xn = vg_bp_pxn;
    if xn > BP_XMAX {
        return 0;
    }
    mem_copy(bufaddr(vga_bp_env), bufaddr(vga_bp_penv), BP_ENV);
    if xn > 0 {
        mem_copy(mem_sl(bufaddr(vga_bp_sx), BP_XMAX, 0, xn), mem_sl(b, n, vg_bp_pxo, xn), xn);
    }
    vg_bp_xn = xn;
    let to = vg_bp_pto;
    let te = vg_bp_pte;
    if te > n || to > te {
        return 0;
    }
    if vgb_bp_start(vg_bp_pep, vg_bp_pv) == 0 {
        return 0;
    }
    let q = to;
    let i = 0;
    while q < te && i < PR_MAXTX fuel PR_MAXTX {
        let nx = vgb_bp_item(b, n, q, te);
        let it = vg_bp_it;
        let m = vg_bp_itn;
        if nx == 0 || it > n || m > n - it {
            return vg_bp_abort();
        }
        if vg_bp_put(mem_sl(b, n, it, m), m) == 0 {
            return 0;
        }
        q = nx;
        i = i + 1;
    }
    return vg_bp_close(d);
}

// ---- receiving ----

// The streamed verify's seam: W7's vt_sx_begin / vt_sx_txs / vt_sx_end /
// vt_sx_abort (the verify in a forked child) go here. Today they count and
// record; with TL_BP=1 or 2 vg_bp_blk compares what they recorded with the
// channel 3 block. s is the stream's slot (net/bparts.tl: two streams, the
// node's view and the next, may be open or ended at once).
//   vgb_sx_begin(s, epoch, view, env, envn)  a stream of view opened: env
//     is part 0's env record (BP_ENV bytes, net/bparts.tl's layout: parent
//     view, number, timestamp ms, gas limit, base fee, parent digest,
//     leader key, fee recipient, extra length) and the extra data after it
//     (envn = BP_ENV + its length). Nothing has executed yet.
//   vgb_sx_txs(s, recs, n, k)  the stream's next k transactions in
//     execution order, as n bytes of records (u64 LE length, raw bytes).
//     1 go on; 0 the verifier gave up (the stream is aborted, BpWhy.Verify).
//   vgb_sx_end(s, digest, total)  the final part: the header digest the
//     channel 3 proposal will have and the stream's transaction count. The
//     verdict (W7: 1 valid, 0 invalid, 2 pending); today 1.
//   vgb_sx_abort(s, why)  the stream is gone (a BpWhy, None when its block
//     came): drop its state (today's records are reset by the next begin).
@span(env, envn) fn vgb_sx_begin(s: u64, epoch: Epoch, view: View, env: u64, envn: u64) -> u64 {
    if s >= BP_NS {
        return 0;
    }
    vg_bp_rxn[s] = 0;
    vg_bp_rxk[s] = 0;
    vg_bp_rxbad[s] = 0;
    vg_bp_renvn[s] = 0;
    if envn > VG_BP_ECAP {
        return 0;
    }
    mem_copy(mem_sl(bufaddr(vga_bp_renv), VG_BP_ECAP2, s * VG_BP_ECAP, envn), env, envn);
    vg_bp_renvn[s] = envn;
    return 1;
}

@span(recs, n) fn vgb_sx_txs(s: u64, recs: u64, n: u64, k: u64) -> u64 {
    if vg_bp == 0 || s >= BP_NS || vg_bp_rxbad[s] == 1 {
        return 1;
    }
    let o = vg_bp_rxn[s];
    if o > VG_BP_RCAP || n > VG_BP_RCAP - o {
        vg_bp_rxbad[s] = 1;
        return 1;
    }
    mem_copy(mem_sl(bufaddr(vga_bp_rx), VG_BP_RCAP2, s * VG_BP_RCAP + o, n), recs, n);
    vg_bp_rxn[s] = o + n;
    vg_bp_rxk[s] = wadd(vg_bp_rxk[s], k);
    return 1;
}

@span(digest, 32) fn vgb_sx_end(s: u64, digest: u64, total: u64) -> u64 {
    return 1;
}

fn vgb_sx_abort(s: u64, why: BpWhy) -> u64 {
    return 0;
}

// The loaded stream (net/bparts.tl bps_s) was aborted for reason r:
// counted, the seam told.
fn vgb_bp_ab(r: BpWhy) -> u64 {
    if r < BpWhy.View {     // an abort reason (BP_NR)
        vg_n_bp_ab[r] = wadd(vg_n_bp_ab[r], 1);
    }
    return vgb_sx_abort(bps_s, r);
}

// The part bp_dec just read (p, n bytes) comes from its view's leader:
// part 0's env names the sending peer as the leader, and when this epoch's
// leader of the view is known (its seed came), it is that peer. 1 yes, 2
// not known yet (provisional: vgb_bp_conf confirms it later), 0 no.
// Budget: today's static bound, ratchets down (the view's leader key lookup and compare).
@insns(3149)
@span(p, n) fn vgb_bp_lok(p: u64, n: u64) -> u64 {
    let key = vd_keyp(np_from);
    if bpd_idx == 0 && bpd_flags != BP_F_ABORT {
        if n < BP_HDR + BP_ENV || mem_eq(mem_sl(p, n, BP_HDR + 72, 32), key, 32) == 0 {
            return 0;
        }
    }
    // sx_leader traps on a view whose offset overflows: none so far ahead
    if bpd_epoch != vd_epoch || bpd_view >= 4611686018427387904 {
        return 2;
    }
    let l = sx_leader(bpd_view);
    if l == SX_NOLEADER || l >= SX_NMAX {
        return 2;
    }
    if sx_participant_pk(l, bufaddr(vga_bp_k32)) != 1 {
        return 0;
    }
    return mem_eq(bufaddr(vga_bp_k32), key, 32);
}

// Slot s's provisional stream once its view's leader is known (this
// epoch's): confirmed when the leader is the stream's peer, else aborted,
// ended or not (BpWhy.Leader; net/bparts.tl bp_conf). 1 aborted.
// Budget: today's static bound, ratchets down (the view's leader key lookup and compare).
@insns(1378)
fn vgb_bp_conf(s: u64) -> u64 {
    if s >= BP_NS || bpx_st[s] == 0 || bpx_pv[s] == 0 || bpx_epoch[s] != vd_epoch {
        return 0;
    }
    let v = bpx_view[s];
    // sx_leader traps on a view whose offset overflows: none so far ahead
    if v >= 4611686018427387904 {
        return 0;
    }
    let l = sx_leader(v);
    if l == SX_NOLEADER || l >= SX_NMAX {
        return 0;
    }
    let ok = 0;
    if sx_participant_pk(l, bufaddr(vga_bp_k32)) == 1 && mem_eq(bufaddr(vga_bp_k32), vd_keyp(bpx_from[s]), 32) == 1 {
        ok = 1;
    }
    if bp_conf(s, ok) == 0 {
        return 0;
    }
    vgb_bp_ab(BpWhy.Leader);
    return 1;
}

// The node's epoch, view and finalized view to the slots (net/bparts.tl
// bp_cur) at now (ms): an ended stream it dropped (its view finalized, or
// its block never came) is gone.
fn vg_bp_view(now: u64) -> u64 {
    let d = bp_cur(vd_epoch, sx_view[0], sx_finv[0], now);
    if (d & 1) != 0 {
        vgb_sx_abort(0, BpWhy.Block);
    }
    if (d & 2) != 0 {
        vgb_sx_abort(1, BpWhy.Block);
    }
    return d;
}

// A part (channel 6, tag BP_TAG) from peer np_from.
@span(p, n) fn vg_bp_in(p: u64, n: u64) -> u64 {
    vg_n_bp_in = wadd(vg_n_bp_in, 1);
    if vg_bp == 0 {
        return 0;
    }
    let now = sk_now_ms();
    vg_bp_view(now);
    let e = bp_dec(p, n);
    let lok = 0;
    if e == BpErr.None {
        lok = vgb_bp_lok(p, n);
    }
    let a = bp_rx(p, n, e, np_from, lok, now);
    let s = bps_s;
    if (a & BP_A_ABORT) != 0 {
        vgb_bp_ab(bps_why);
    }
    if (a & (BP_A_STALE | BP_A_DROP)) != 0 {
        vg_n_bp_drop = wadd(vg_n_bp_drop, 1);
        if a == BP_A_DROP && bps_why == BpWhy.View {
            vg_n_bp_vdrop = wadd(vg_n_bp_vdrop, 1);
        }
    }
    if s >= BP_NS {
        return a;
    }
    if (a & BP_A_BEGIN) != 0 {
        vg_bp_t0[s] = sk_now_us();
        vg_bp_tf[s] = 0;
        if bpx_nx[s] == 1 {
            vg_n_bp_nopen = wadd(vg_n_bp_nopen, 1);
        }
        let xn = bpd_xn;
        if xn > BP_XMAX {
            return 0;
        }
        let en = BP_ENV + xn;
        vgb_sx_begin(s, bpd_epoch, bpd_view, mem_sl(p, n, BP_HDR, en), en);
    }
    let tn = bpd_txn;
    let to = bpd_tx;
    if (a & BP_A_TXS) != 0 && tn > 0 {
        if vgb_sx_txs(s, mem_sl(p, n, to, tn), tn, bpd_k) == 0 {
            bp_drop(s);
            vgb_bp_ab(BpWhy.Verify);
            return 0;
        }
    }
    if (a & BP_A_END) != 0 {
        vg_bp_tf[s] = sk_now_us();
        vg_n_bp_end = wadd(vg_n_bp_end, 1);
        vgb_sx_end(s, bufaddr(bps_dig), bps_n);
    }
    return a;
}

// The loaded stream (vg_bp_slots loads each open stream of a view the node
// has entered) with no part, nor its view's start, for BP_TMO_MS is
// aborted.
// Budget: today's static bound, ratchets down (the stream timeout on every idle pass).
@insns(106)
fn vg_bp_idle() -> u64 {
    if vg_bp != 0 && bps_st == 1 && bp_tick(sk_now_ms()) == 1 {
        vgb_bp_ab(BpWhy.Timeout);
    }
    return 0;
}

// Between messages, while a slot holds a stream: the node's view to the
// slots (vg_bp_view), provisional streams confirmed or aborted once their
// view's leader is known (vgb_bp_conf), and each open stream of an entered
// view timed (vg_bp_idle).
// Budget: today's static bound, ratchets down (both slots' leader checks and timeouts).
@insns(3516)
fn vg_bp_slots() -> u64 {
    if vg_bp == 0 || (bpx_st[0] == 0 && bpx_st[1] == 0) {
        return 0;
    }
    vg_bp_view(sk_now_ms());
    let s = 0;
    while s < BP_NS fuel BP_NS {
        vgb_bp_conf(s);
        if bp_due(s) == 1 {
            vg_bp_idle();
            bp_store(s);
        }
        s = s + 1;
    }
    return 0;
}

// TL_BP=1, 2: slot s's ended stream (what vgb_sx_* recorded, its digest)
// equals the block b (n bytes, digest d) vgb_bp_parse just read: env
// record, extra data, every transaction in order, digest. 1 equal.
@span(d, 32, b, n) fn vgb_bp_same(s: u64, d: u64, b: u64, n: u64) -> u64 {
    if s >= BP_NS || vg_bp_rxbad[s] == 1 || mem_eq(mem_sl(bufaddr(bpx_dig), 64, s * 32, 32), d, 32) == 0 {
        return 0;
    }
    let xn = vg_bp_pxn;
    if xn > BP_XMAX || vg_bp_renvn[s] != BP_ENV + xn {
        return 0;
    }
    let re = mem_sl(bufaddr(vga_bp_renv), VG_BP_ECAP2, s * VG_BP_ECAP, VG_BP_ECAP);
    if mem_eq(mem_sl(re, VG_BP_ECAP, 0, BP_ENV), bufaddr(vga_bp_penv), BP_ENV) == 0 {
        return 0;
    }
    if xn > 0 && mem_eq(mem_sl(re, VG_BP_ECAP, BP_ENV, xn), mem_sl(b, n, vg_bp_pxo, xn), xn) == 0 {
        return 0;
    }
    let rx = mem_sl(bufaddr(vga_bp_rx), VG_BP_RCAP2, s * VG_BP_RCAP, VG_BP_RCAP);
    let rn = vg_bp_rxn[s];
    if rn > VG_BP_RCAP {
        return 0;
    }
    let to = vg_bp_pto;
    let te = vg_bp_pte;
    if te > n || to > te {
        return 0;
    }
    let o = 0;
    let q = to;
    let i = 0;
    while q < te && i < PR_MAXTX fuel PR_MAXTX {
        let nx = vgb_bp_item(b, n, q, te);
        let it = vg_bp_it;
        let m = vg_bp_itn;
        if nx == 0 || it > n || m > n - it || o > rn {
            return 0;
        }
        let r = rn - o;
        if r < 8 {
            return 0;
        }
        let w = load64(mem_sl(rx, VG_BP_RCAP, o, 8));
        if w != m || m > r - 8 {
            return 0;
        }
        if mem_eq(mem_sl(rx, VG_BP_RCAP, o + 8, m), mem_sl(b, n, it, m), m) == 0 {
            return 0;
        }
        o = o + 8 + m;
        q = nx;
        i = i + 1;
    }
    if q != te || o != rn || i != vg_bp_rxk[s] {
        return 0;
    }
    return 1;
}

// node_block's channel 3 path: the block b (n bytes, digest d) of a view
// has arrived. A stream of the view that ended with its digest is a hit
// (W7's verified child's verdict is adopted here, later), else a miss; a
// stream still open for it or an earlier view is aborted (BpWhy.Block), an
// ended one of an earlier view dropped; the next view's stays.
@span(d, 32, b, n) fn vg_bp_blk(d: u64, b: u64, n: u64) -> u64 {
    if vg_bp == 0 || np_ch != 3 {
        return 0;
    }
    let t3 = np_rx3_done;
    if vgb_bp_parse(b, n) == 0 {
        return 0;
    }
    let v = vg_bp_pv;
    if wadd(v, 1) == vg_bp_cv {
        return 0;
    }
    vg_bp_cv = wadd(v, 1);
    let x = bp_blk(vg_bp_pep, v);
    let h = bps_h;
    let s = 0;
    while s < BP_NS fuel BP_NS {
        if (x & (1 << s)) != 0 {
            bps_s = s;
            vgb_bp_ab(BpWhy.Block);
        }
        if (x & (1 << (BP_NS + s))) != 0 {
            vgb_sx_abort(s, BpWhy.Block);    // its block never came
        }
        s = s + 1;
    }
    let hit = 0;
    if h < BP_NS {
        if mem_eq(mem_sl(bufaddr(bpx_dig), 64, h * 32, 32), d, 32) == 1 {
            hit = 1;
            if bpx_nx[h] == 1 {
                vg_n_bp_nhit = wadd(vg_n_bp_nhit, 1);
            }
        }
        if vgb_bp_same(h, d, b, n) == 1 {
            vg_n_bp_match = wadd(vg_n_bp_match, 1);
        } else {
            vg_n_bp_mism = wadd(vg_n_bp_mism, 1);
        }
        if vd_rx3_on == 1 {
            na_eputs(bufaddr(vg_m_bpr), 18);
            na_enum(v);
            na_eputs(bufaddr(vg_m_bpr0), 7);
            na_enum(wsub(t3, vg_bp_t0[h]));
            na_eputs(bufaddr(vg_m_bprf), 8);
            na_enum(wsub(t3, vg_bp_tf[h]));
            na_eputs(bufaddr(vg_m_bprh), 5);
            na_enum(hit);
            na_eputs(bufaddr(vg_m_bprt), 5);
            na_enum(bpx_n[h]);
            na_eputs(bufaddr(vg_m_bprp), 7);
            na_enum(bpx_next[h]);
            na_eput(10);
            na_eflush();
        }
        bp_drop(h);
        vgb_sx_abort(h, BpWhy.None);
    }
    if hit == 1 {
        vg_n_bp_hit = wadd(vg_n_bp_hit, 1);
    } else {
        vg_n_bp_miss = wadd(vg_n_bp_miss, 1);
    }
    return hit;
}

// --- devp2p (net/dpeers.tl) ---------------------------------------------------------

var vg_dl: [u8; 512];
fn vg_devp2p_line() -> u64 {
    let n = 0;
    let j = ip;
    while j < in_len && j < IN_CAP && inb[j] != '\n' fuel IN_CAP {
        if n < 511 {
            vg_dl[n] = inb[j];
            n = n + 1;
        }
        j = j + 1;
        ip = j;
    }
    return dw_config(bufaddr(vg_dl), n);
}

@span(h32, 32) fn node_dw_have(h32: u64) -> u64 {
    if mp_find(h32) != MP_NONE || mp_was_included(h32) == 1 || vg_iq_seen(h32) == 1 {
        return 1;
    }
    return vr_pool_has(h32);
}

@span(h32, 32) fn node_dw_get(h32: u64) -> u64 {
    let s = mp_find(h32);
    if s != MP_NONE && s < MP_N {
        dw_gp = mp_raw[s];
        return mp_len[s];
    }
    let n = vr_pool_raw(h32);
    dw_gp = vr_rawp;
    return n;
}

// A devp2p peer turned live (a tempo node that restarted, or reconnected
// after a drop): the mempool's newest VG_DW_POOL entries announced to it
// alone, so it requests what it missed while it was away.
const VG_DW_POOL = 16384;
@total fn node_dw_live(i: u64) -> u64 {
    if mp_on == 0 {
        return 0;
    }
    // a tempolang peer has the pool from channel 6 (dw_skip_tl)
    if i < DW_MAX && dw_skip_tl == 1 && dw_tl[i] == 1 {
        return 0;
    }
    let q = mp_head;
    let t = mp_tail;
    if t > VG_DW_POOL {
        if t - VG_DW_POOL > q {
            q = t - VG_DW_POOL;
        }
    }
    let n = 0;
    while n < MP_N && q < mp_tail fuel MP_N {
        n = n + 1;
        let s = mp_slot(q);
        if mp_st[s] != MpState.Free {
            let rn = mp_len[s];
            dw_ann_add(i, mp_raw_of(s, rn), rn, mp_hash_of(s));
        }
        q = q + 1;
    }
    dw_ann_to(i);
    return 0;
}

// A finalized block from the block store for net/dpeers.tl's eth/68
// replies, by hash (h32) or else by number: its raw RLP at dw_gp, the
// length returned (0: not held).
var vg_dwb: u64;
const VG_DWB = 16777216;
const VG_GEN_MAX = 1048576;
var vg_gen_raw: u64;    // block 0 (the store holds finalized blocks only)
var vg_gen_n: u64;
var vg_gen_h: [u8; 32];
// The VG_DWB-byte block buffer, allocated on first use.
@span(return, VG_DWB) fn vg_dwbp() -> u64 {
    if vg_dwb == 0 {
        vg_dwb = nd_alloc(VG_DWB);
    }
    if vg_dwb == 0 { rt_fatal(99); return 0; }
    return vg_dwb;
}

// By hash (h32: a 32-byte hash, read only when not 0) or by number (h32 0).
@total @span(h32, 32) fn node_dw_block(h32: u64, num: u64) -> u64 {
    if vg_gen_n != 0 && ((h32 == 0 && num == 0) || (h32 != 0 && mem_eq(h32, bufaddr(vg_gen_h), 32) == 1)) {
        dw_gp = vg_gen_raw;
        return vg_gen_n;
    }
    let e = U64_ALL;
    if h32 != 0 {
        e = bs_by_dig(h32);
    } else {
        e = bs_by_height(num);
    }
    if e == U64_ALL || BS_HDR + bs_ecl(e) + bs_ebl(e) > VG_DWB {
        return 0;
    }
    if bs_read(e, vg_dwbp(), VG_DWB) != 1 {
        return 0;
    }
    dw_gp = vg_dwb + BS_HDR + bs_cl;
    return bs_bl;
}

// A devp2p peer's transaction: queued for admission as channel 6's are.
@span(p, n) fn node_dw_tx(p: u64, n: u64) -> u64 {
    vt_settle(VtSite.Dwtx);           // voter.tl vt_ds
    if spv_role == 1 {
        return spv_gin_put(2, p, n);
    }
    return vg_iq_put(p, n, 0);
}

// --- hooks ------------------------------------------------------------------------

// The overlay of our proposal's block, which node_propose leaves to the
// next hook (vg_dl_run) once the block went out: the proposal itself goes
// out when node_propose returns, and the peers start verifying at the
// later of it and the block (the load took ~39 ms of every taken build on
// m4-metal-large between the two, the peers holding the block ~14 ms of
// it). Every hook that may read the block's state runs it first.
var vg_dl_on: u64;
var vg_dl_par: [u8; 32];
var vg_dl_out: [u8; 32];
var vg_dl_view: View;
var vg_dl_ts: Millis;
fn vg_dl_run() -> u64 {
    vt_settle(VtSite.Dl);             // a verified block's seal (voter.tl vt_ds)
    pb_fx_pump();                    // TL_BP=1: a speculative child's parts, on every hook (node/pr_bp.tl)
    if vg_dl_on == 0 {
        return 0;
    }
    vg_dl_on = 0;
    if pr_fx_ps != 0 {
        pr_fx_take(bufaddr(vg_dl_par), vg_dl_view, vg_dl_ts, bufaddr(vg_dl_out));   // the deferred overlay (propose.tl pr_fx_load)
    }
    return 0;
}

@run(report) fn node_idle(now: u64) -> u64 {
    vt_settle(VtSite.Idle);           // voter.tl vt_ds
    np_pf_tip = vt_tip_num;          // TL_NETPROF's stat line
    vg_dl_run();
    if vg_inrun == 1 && vg_fed() == 1 && now >= vg_idle_t && now - vg_idle_t >= VG_IDLE_MS {
        vg_idle_t = now;
        mp_poll(now);
        rcw_dispatch();
        if pr_ready == 1 {
            pr_preclassify(now, VG_IDLE_PRE_MS);
        }
    }
    vg_spec_cut();
    if vg_sp_pend == 1 {
        vg_spec_run();
    }
    // the stored block's receipt logs, encoded off the commit path
    lz_pend_step(LZ_IDLE_TX);
    if dw_on == 1 {
        dw_set_head(vgc_v32(VT_N), vt_tip_num);
        dw_poll(now);
    }
    vg_bp_slots();
    let pbh = pb_idle();             // TL_BP=1: a speculative child's parts (node/pr_bp.tl): 1 while it streams
    // the gossip batch going out, once it is VG_GB_MS old
    if vg_gbn > 2 && now >= vg_gbt && now - vg_gbt >= VG_GB_MS {
        vg_gb_flush();
    }
    if vg_iq_n > 0 {
        return 2;
    }
    if (vg_gbn > 2 || pbh == 1) && vg_in_hot == 0 {
        return 1;                    // (a streaming child's records go out within 1 ms)
    }
    return vg_in_hot;
}

// 1 when transactions reach the mempool: from its source (an "M" line) or
// from the RPC's pool (vr_on: the harness front names no "M" file).
// The idle classification waits on it, and speculative builds on
// vg_spec_fed: on mp_fd alone every RPC-fed validator built each proposal
// inline, after its parent's notarization (spec built/used 0/0 on every
// AWS validator).
@total fn vg_fed() -> u64 {
    if mp_fd != 0 || vr_on == 1 {
        return 1;
    }
    return 0;
}

// 1 when speculative builds have a mempool source: an "M" line, or the RPC
// pool of a validator among several (vd_n, the epoch's players). A lone
// validator fed through its RPC (the load harness's: one validator, no "M"
// line) builds every proposal when it is due: with speculative builds there
// (vg_fed alone) a txgen tip20 load fell from 34.7k to 3.6k tx/s, blocks
// of ~600 transactions with the leader waiting ~250 ms a block (why the
// child's blocks starve is open). vg_spec_rpc's @pre(n > 1) makes
// the RPC pool's gate without the count error 72 (bugrev/spec_lone_rpc).
@total fn vg_spec_fed() -> u64 {
    if mp_fd != 0 {
        return 1;
    }
    let nv = vd_n;
    if vr_on == 1 && nv > 1 {
        return vg_spec_rpc(nv);
    }
    return 0;
}
@total @pre(n > 1) fn vg_spec_rpc(n: u64) -> u64 {
    return 1;
}

// 1 when view v's leader is known (the seed of the view before it, or
// round robin) and is another validator: a speculative build for v is
// wasted work that competes with verification for the cores.
var vg_n_sp_skip: u64;             // speculative builds not started or cut short for that
@total fn vg_other_leads(v: u64) -> u64 {
    let l = sx_leader(v);
    if l == SX_NOLEADER || l >= SX_NMAX || l == sx_me[sx_inst] {
        return 0;
    }
    return 1;
}

// The forked child still building for a view that another validator
// turned out to lead (its seed came after the fork): stop it.
fn vg_spec_cut() -> u64 {
    if pr_fx_pid[0] == 0 || pr_fx == 0 || mem_ld64(pr_fxm(), PR_FX_SZ / 8, 1) != 1 {
        return 0;
    }
    if vg_other_leads(mem_ld64(pr_fxm(), PR_FX_SZ / 8, 4)) == 0 {
        return 0;
    }
    pr_fx_reap(0);
    vg_n_sp_skip = wadd(vg_n_sp_skip, 1);
    return 1;
}

// A speculative build on the verified block digest of view v, for the
// next idle step (the latest view only: a fetched ancestor's is late).
// Views count from 0 again in each epoch, so a later epoch's view is the
// latest whatever its number (comparing the views alone kept every
// speculative build off from an epoch's boundary until its views passed
// the last epoch's: 120-height epochs on four tl validators at 30k tx/s
// built every proposal inline).
fn vg_spec_want(digest: u64, v: VgView) -> u64 {
    if v == U64_ALL || vg_spec == 0 || vg_inrun == 0 || vg_spec_fed() == 0 {
        return 0;
    }
    if sx_hook_epoch < vg_sp_epoch || (sx_hook_epoch == vg_sp_epoch && vg_sp_any == 1 && v <= vg_sp_pview) {
        return 0;
    }
    vg_sp_any = 1;
    mem_copy(bufaddr(vg_sp_par), digest, 32);
    vg_sp_pview = v;
    vg_sp_view = v + 1;
    vg_sp_epoch = sx_hook_epoch;
    vg_sp_pend = 1;
    return 1;
}

// The pending speculative build: not near an epoch's boundary (its
// outcome, re-proposal and dealer logs go through node_propose).
@run(report) fn vg_spec_run() -> u64 {
    vg_sp_pend = 0;
    if pr_ready == 0 {
        return 0;
    }
    if vg_other_leads(vg_sp_view) == 1 {
        vg_n_sp_skip = wadd(vg_n_sp_skip, 1);
        return 0;
    }
    let par = bufaddr(vg_sp_par);
    if vg_pace_wait(par, sk_now_ms()) > 0 {
        vg_sp_pend = 1;              // not before the cadence's build time
        return 0;
    }
    if ep_len != 0 {
        let ph = vg_height(par);
        if ph >= U64_ALL - 2 || ph + 2 >= ep_last(vg_sp_epoch) || vg_can_log(vg_sp_epoch, ph + 1) == 1 {
            return 0;
        }
    }
    vt_extra_n = 0;
    vt_ctx_epoch = vg_sp_epoch;
    vt_ctx_pview = vg_sp_pview;
    sx_participant_pk(vd_me, vgc_v32(VT_N + 1));
    vt_build_ms = vg_build_ms;
    vt_sel_ms = vg_sel_ms;
    let now = sk_now_ms();
    mp_poll(now);
    if vg_spec == 2 {
        vpx_wm_tick();               // TL_WARM_BUILD: the workers the child builds on
        flush();
        if vd_tr != 0 {
            vd_tr_ev('q', vg_sp_view, 0);
        }
        return pr_fork(par, vg_sp_view, now);
    }
    return pr_sp_build(par, vg_sp_view, now);
}

@span(digest, 32, bytes, len) fn node_block(digest: u64, bytes: u64, len: Len) -> u64 {
    vt_settle(VtSite.Block);          // voter.tl vt_ds
    vg_dl_run();
    // TL_NETPROF: the compare is NP_PF_BP's (TL_BP on), folded into
    // channel 3's handling (NP_PF_CH3R) when that is open
    if vg_bp != 0 && np_pf_in == 0 {
        let pk = np_pf_ib(NP_PF_BP);
        vg_bp_blk(digest, bytes, len);
        np_pf_ie(pk, NP_PF_BP);
    } else {
        vg_bp_blk(digest, bytes, len);
    }
    vt_node_block(digest, bytes, len);
    np_pf_iclose(NP_PF_CH3R);
    let s = vt_find(digest);
    if s < VT_N {
        vg_want_missing(digest, sx_now[0]);
        if vg_arr_d[s] != load64(digest) {
            vg_arr_d[s] = load64(digest);
            vg_arr[s] = sk_now_ms();
            if vd_tr != 0 {
                vd_tr_ev('a', vt_num[s], 0);
            }
        }
        // its workers start on it now (node/vpx.tl), before node_verify
        vpx_hand(s, 1);
    }
    vg_try_fin();
    return 0;
}

// The ready-count hold's in-flight count (node/vr_hold.tl): per candidate
// slot, the transactions of the block it holds once this validator built or
// verified it (vg_inf_n, for the digest whose first 8 bytes are vg_inf_d).
// vg_inf_pub sums, over the heights above the finalized tip, the smallest
// such count at each height (a fork counts at most its lighter branch, so
// the sum never runs high) and publishes it, at most every VG_INF_MS, with
// the time it was counted:
// with TL_SPLITVAL in the shared words VRH_C_INFL and VRH_C_INFT, which only
// the consensus process writes and the mempool process reads here (it runs
// node_intake too), else through node/vr_hold.tl's vrh_rd.
var vg_inf_n: [u64; 256];
var vg_inf_d: [u64; 256];
var vg_inf_min: [u64; 16];

@span(digest, 32) fn vg_inf_note(digest: u64, n: u64) -> u64 {
    let s = vt_find(digest);
    if s < VT_N {
        vg_inf_n[s] = n;
        vg_inf_d[s] = mem_ld64(digest, 4, 0);
    }
    return 0;
}

fn vg_inf_count() -> u64 {
    let h = 0;
    while h < 16 fuel 16 {
        vg_inf_min[h] = U64_ALL;
        h = h + 1;
    }
    let tip = vt_tip_num;
    let s = 0;
    while s < VT_N fuel 256 {
        let num = vt_num[s];
        if vt_st[s] == VtSt.Valid && num > tip && wsub(num, tip) <= 16 && vg_inf_d[s] != 0 && vg_inf_d[s] == mem_ld64(vgc_v32(s), 4, 0) {
            let k = wsub(wsub(num, tip), 1);
            if k < 16 && vg_inf_n[s] < vg_inf_min[k] {
                vg_inf_min[k] = vg_inf_n[s];
            }
        }
        s = s + 1;
    }
    let sum = 0;
    h = 0;
    while h < 16 fuel 16 {
        if vg_inf_min[h] != U64_ALL {
            sum = wadd(sum, vg_inf_min[h]);
        }
        h = h + 1;
    }
    return sum;
}

var vg_inf_last: u64;         // when vg_inf_pub last counted (monotonic ms)
const VG_INF_MS = 20;         // at most once per this many ms (a count scans every slot)
fn vg_inf_pub() -> u64 {
    if vrh_rn == 0 {
        return 0;
    }
    if spv_role == 2 {
        // the mempool process reads what the consensus process published
        let rc = spv_ctlp();
        vrh_rd(mem_ld64(rc, 512, VRH_C_INFL / 8), mem_ld64(rc, 512, VRH_C_INFT / 8));
        return 0;
    }
    let t = imp_now_ms();
    if t >= vg_inf_last && t - vg_inf_last < VG_INF_MS {
        return 0;
    }
    vg_inf_last = t;
    let n = vg_inf_count();
    if spv_role == 1 {
        let c = spv_ctlp();
        mem_st64(c, 512, VRH_C_INFL / 8, n);
        mem_st64(c, 512, VRH_C_INFT / 8, t);
        return 0;
    }
    vrh_rd(n, t);
    return 0;
}

@span(parent, 32, digest, 32) fn node_verify(parent: u64, digest: u64) -> u64 {
    let q = imp_now_us();
    vt_settle(VtSite.Nverify);        // voter.tl vt_ds
    vg_dl_run();
    q = vg_nv(0, q);
    // the epoch's boundary block re-proposed in a later view (commonware
    // marshal: no block past an epoch's last height)
    if ep_len != 0 && mem_eq(digest, parent, 32) == 1 {
        let ph = vg_height(digest);
        if ph == U64_ALL {
            vg_ver_pend = wadd(vg_ver_pend, 1);
            vg_want_missing(digest, wadd(sx_now[0], vd_fetch));
            return 2;
        }
        if ph == ep_last(sx_hook_epoch) {
            vg_n_repro = wadd(vg_n_repro, 1);
            vg_ver_ok = wadd(vg_ver_ok, 1);
            vd_ver_ok = wadd(vd_ver_ok, 1);
            return 1;
        }
        vg_ver_bad = wadd(vg_ver_bad, 1);
        vd_ver_no = wadd(vd_ver_no, 1);
        return 0;
    }
    vt_ctx_on = 1;
    vt_ctx_epoch = sx_hook_epoch;
    vt_ctx_view = sx_hook_view;
    vt_ctx_pview = sx_hook_parent_view;
    q = imp_now_us();
    if sx_participant_pk(sx_hook_leader, vgc_v32(VT_N + 1)) != 1 {
        vg_ver_bad = wadd(vg_ver_bad, 1);
        vt_ctx_on = 0;
        return 0;
    }
    q = vg_nv(1, q);
    if vd_tr != 0 {
        vd_tr_ev('v', sx_hook_view, 0);
    }
    q = vg_nv(2, q);
    vpx_want(digest, 0);
    vg_nv(3, q);
    let vx0 = vt_vx_n;
    if vg_vx != 0 {
        vg_vx_snap();
    }
    vt_ds_want = 1;                  // its seal after the vote (voter.tl vt_ds)
    let r = vt_node_verify(parent, digest);
    vt_ds_want = 0;
    if vg_vx != 0 && vt_vx_n > vx0 {
        vg_vx_vline(digest, r);
    }
    if r == 1 && vt_vx_n > vx0 {
        vg_inf_note(digest, vt_vx_ltx);
    }
    q = imp_now_us();
    vg_nvp[5] = 0;
    if vd_tr != 0 {
        vd_tr_ev('w', sx_hook_view, r);
    }
    vt_ctx_on = 0;
    if r == 1 {
        r = vg_check_boundary(parent, digest);
    }
    q = vg_nv(4, q);
    if r == 1 {
        vg_ver_ok = wadd(vg_ver_ok, 1);
        vd_ver_ok = wadd(vd_ver_ok, 1);
        vg_spec_want(digest, sx_hook_view);
        vg_nv(5, q);
    } else if r == 0 {
        vg_ver_bad = wadd(vg_ver_bad, 1);
        vd_ver_no = wadd(vd_ver_no, 1);
        put('X');
        put(' ');
        put_num(sx_hook_view);
        put(' ');
        put_num(vt_last_code);
        put(' ');
        vg_hex32(digest);
        put(10);
        flush();
    } else {
        vg_ver_pend = wadd(vg_ver_pend, 1);
        vg_want_missing(digest, wadd(sx_now[0], vd_fetch));
    }
    return r;
}

var vg_cpar: [u8; 32];

@span(digest, 32) fn node_certify(digest: u64) -> u64 {
    // no vt_settle: the tip check and vt_node_certify read slots alone (a
    // held block goes through node_verify, which settles), so a verified
    // block's seal stays after the finalize vote this certification sends
    // a boundary block re-proposed after we committed it
    if vt_have_tip == 1 && mem_eq(digest, bufaddr(vt_tip), 32) == 1 {
        return 1;
    }
    // A notarized block we never verified: our notarize vote came from the
    // journal (we restarted after voting) or its bytes came late. Verify it
    // here with the view's context when its leader is known (the voter set
    // sx_hook_*), else vt_node_certify verifies its execution alone; a
    // block that is missing (or its ancestors) is fetched.
    let s = vt_find(digest);
    if s >= VT_N {
        vg_want_missing(digest, wadd(sx_now[0], vd_fetch));
        return 2;
    }
    if vt_st[s] == VtSt.Have && sx_hook_leader != SX_NOLEADER {
        mem_copy(bufaddr(vg_cpar), bufaddr(vt_par) + s * 32, 32);
        if node_verify(bufaddr(vg_cpar), digest) == 0 {
            return 0;
        }
    }
    let r = vt_node_certify(digest);
    if r == 2 {
        vg_want_missing(digest, wadd(sx_now[0], vd_fetch));
    }
    return r;
}

// " w=<unix ms>" (the wall clock) at the end of every P and F line, so a
// soak's proposals and finalizations line up with the other nodes' logs.
@total fn vg_wall() -> u64 {
    put(' ');
    put('w');
    put('=');
    put_num(sk_now_ms());
    return 0;
}


// ep_hdr of slot s's block (s < VT_N).
@pre(s < VT_N) fn vgc_hdr(s: u64) -> u64 {
    let n = vt_len[s];
    return ep_hdr(vt_rawb(s, n), n);
}

// node/voter.tl's 32-byte words: slot k's digest (k < VT_N), the
// finalized tip's digest (k == VT_N), the leader's key (k == VT_N + 1);
// runs vt_init first when it has not run.
@span(return, 32) fn vgc_v32(k: u64) -> u64 {
    if vt_ready == 0 {
        vt_init();
    }
    if k > VT_N + 1 {
        rt_fatal(70);
    }
    if k == VT_N {
        return bufaddr(vt_tip);
    }
    if k == VT_N + 1 {
        return bufaddr(vt_ctx_leader);
    }
    return mem_sl(bufaddr(vt_dig), VT_N * 32, k * 32, 32);
}

// " <key>=<value>" on a P line.
@span(k, kn) fn vg_kv(k: u64, kn: u64, v: u64) -> u64 {
    put(' ');
    vga_puts(k, kn);
    put('=');
    put_num(v);
    return 0;
}

// ms until a block on parent is due to be built (the cadence above), 0
// when now: its timestamp plus vg_block_ms, less the last build's time
// (at most half the cadence).
fn vg_pace_wait(parent: u64, now: u64) -> u64 {
    if vg_block_ms == 0 {
        return 0;
    }
    // the parent: a candidate, or the finalized tip (a block finalizes
    // within a view or two, before its child's leader is known)
    let pms = 0;
    let pn = 0;
    let s = vt_find(parent);
    if s < VT_N {
        pms = vt_ms[s];
        pn = vt_num[s];
    } else if vt_have_tip == 1 && mem_eq(parent, bufaddr(vt_tip), 32) == 1 {
        pms = vt_tip_ms;
        pn = vt_tip_num;
    } else {
        return 0;
    }
    if ep_len != 0 && pn == ep_last(ep_of(pn)) {
        return 0;
    }
    let lead = pr_ms;
    if lead > vg_block_ms / 2 {
        lead = vg_block_ms / 2;
    }
    let due = wadd(pms, wsub(vg_block_ms, lead));
    if now >= due {
        return 0;
    }
    return due - now;
}

var vg_k_pre: [u8; 8] = "pre";
var vg_k_cls: [u8; 8] = "cls_us";
var vg_k_lres: [u8; 8] = "lres_us";
var vg_k_mrg: [u8; 16] = "merge_us";
var vg_k_root: [u8; 8] = "root_us";
var vg_k_seal: [u8; 8] = "seal_us";
var vg_k_lanes: [u8; 8] = "lanes";
var vg_k_fta: [u8; 8] = "ft_aa";
var vg_k_ftn: [u8; 8] = "ft_n";
var vg_k_ftf: [u8; 8] = "ft_f";
var vg_k_ftt: [u8; 8] = "ft_t";
var vg_k_far: [u8; 8] = "far";
var vg_k_wait: [u8; 8] = "wait_us";
var vg_k_send: [u8; 8] = "send_us";
var vg_k_oc: [u8; 8] = "oc_us";
var vg_k_pace: [u8; 8] = "pace_ms";
var vg_k_hs: [u8; 8] = "hs_ms";
var vg_k_pa: [u8; 8] = "pa_ms";
var vg_k_fin: [u8; 8] = "fin_us";
var vg_k_dr: [u8; 8] = "dr";
var vg_pa_ms: Millis;

@budget(stage=broadcast, us_tx=0.2, ratchet=1.3, field=P.send_us, per=P.t)
@span(parent, 32, out, 32) fn node_propose(parent: u64, view: u64, ts_ms: Millis, out: u64) -> u64 {
    if vd_tr != 0 {
        vd_tr_ev('b', view, 0);
    }
    vt_settle(VtSite.Propose);        // voter.tl vt_ds
    vg_dl_run();
    pr_fx_ps = 0;                    // a deferred load not made by now is not made
    let qu = imp_now_us();
    let ocu = 0;
    vt_extra_n = 0;
    let what = 0;
    let pnow = sk_now_ms();
    mp_poll(pnow);
    if vg_pace_v != wadd(view, 1) {
        vg_pace_v = wadd(view, 1);
        vg_pace_t0 = pnow;
    }
    if vg_pace_wait(parent, pnow) > 0 {
        return 0;
    }
    vg_pace_ms = wsub(pnow, vg_pace_t0);
    vg_pa_ms = U64_ALL;
    let pas = vt_find(parent);
    if pas < VT_N && vg_arr_d[pas] == mem_ld64(vgc_v32(pas), 4, 0) && pnow >= vg_arr[pas] {
        vg_pa_ms = wsub(pnow, vg_arr[pas]);
    }
    if vg_pace_ms > 0 {
        vg_n_pace = wadd(vg_n_pace, 1);
    }
    if ep_len != 0 {
        let ph = vg_height(parent);
        let e = sx_hook_epoch;
        if ph != U64_ALL && ph == ep_last(e) {
            // the parent is the epoch's last block: re-propose it
            mem_copy(out, parent, 32);
            vg_n_repro_prop = wadd(vg_n_repro_prop, 1);
            put('P');
            put(' ');
            put_num(view);
            put(' ');
            put_num(ph);
            put(' ');
            vg_hex32(out);
            put(' ');
            put('r');
            vg_wall();
            put(10);
            flush();
            return 1;
        }
        if ph != U64_ALL && ph + 1 == ep_last(e) {
            ocu = imp_now_us();
            let on = vg_outcome(parent, e, ph + 1);
            ocu = wsub(imp_now_us(), ocu);
            if on == 0 {
                vg_prop_fail = wadd(vg_prop_fail, 1);
                vga_puts(bufaddr(vg_m_pnoout), 48);
                put_num(view);
                vg_wall();
                put(10);
                flush();
                return 0;
            }
            vt_extra = bufaddr(vg_oc);
            vt_extra_n = on;
            what = 1;
        } else if ph != U64_ALL && vg_can_log(e, ph + 1) == 1 {
            vt_extra = bufaddr(vd_dlog);
            vt_extra_n = vd_dlogn;
            what = 2;
        } else if ph != U64_ALL && vg_log_hold(e, ph + 1, view) == 1 {
            // our log is a few acks away: this view may be our only one
            // before the boundary, so wait for it (the voter asks again)
            return 0;
        }
    }
    vt_ctx_epoch = sx_hook_epoch;
    vt_ctx_pview = sx_hook_parent_view;
    sx_participant_pk(vd_me, vgc_v32(VT_N + 1));
    vt_build_ms = vg_build_ms;
    vt_sel_ms = vg_sel_ms;
    // the mempool process's ready transactions into the builder's mempool
    // before it selects (node/spv.tl spv_drain; TL_SPLITVAL's consensus
    // process only)
    spv_drain();
    pb_now = 1;                      // TL_BP=1: the build below sends its parts as it executes (node/pr_bp.tl)
    pr_fx_dd = 1;                    // the child's overlay loaded after the broadcast below
    let r = vgl_vt_node_propose(parent, view, ts_ms, out);
    pr_fx_dd = 0;
    pb_end();                        // (a stream its build left open: aborted)
    vt_extra_n = 0;
    if r != 1 {
        // the voter asks again on every step until the view ends: count
        // and print a view's failure once per code
        vg_prop_fail = wadd(vg_prop_fail, 1);
        let c = vt_propose_code;
        if c == PrNoBlock.NoParent || c == PrNoBlock.Unverified || c == PrNoBlock.NoPath {
            vg_prop_wait = wadd(vg_prop_wait, 1);
            vg_want_missing(parent, sx_now[0]);
        }
        if view != vg_pf_view || c != vg_pf_code {
            vg_pf_view = view;
            vg_pf_code = c;
            put('P');
            put(' ');
            put_num(view);
            put(' ');
            put('f');
            put('a');
            put('i');
            put('l');
            put(' ');
            put_num(c);
            vg_wall();
            put(10);
            flush();
        }
        return 0;
    }
    let s = vt_find(out);
    if s >= VT_N {
        vg_prop_fail = wadd(vg_prop_fail, 1);
        return 0;
    }
    // TL_BP=2: the block's parts go to the tempolang peers before it
    if vg_bp == 2 {
        let bl = vt_len[s];
        let pk = np_pf_ib(NP_PF_BP);
        vg_bp_send_blk(out, vt_rawb(s, bl), bl);
        np_pf_ie(pk, NP_PF_BP);
    }
    // sent before the line is printed, so the line carries the send's time
    let wu = wsub(imp_now_us(), qu);
    let su = imp_now_us();
    let sl = vt_len[s];
    vg_inf_note(out, pr_nsel);
    let p3 = np_pf_ib(NP_PF_CH3S);
    np_bcast(3, 0, vt_rawb(s, sl), sl);
    np_pf_ie(p3, NP_PF_CH3S);
    su = wsub(imp_now_us(), su);
    if pr_fx_ps != 0 {
        vg_dl_on = 1;                // the deferred overlay: after the proposal (vg_dl_run)
        mem_copy(bufaddr(vg_dl_par), parent, 32);
        mem_copy(bufaddr(vg_dl_out), out, 32);
        vg_dl_view = view;
        vg_dl_ts = ts_ms;
    }
    put('P');
    put(' ');
    put_num(view);
    put(' ');
    vg_prop_ok = wadd(vg_prop_ok, 1);
    put_num(vt_num[s]);
    put(' ');
    vg_hex32(out);
    if pr_nsel > 0 {
        put(' ');
        put('t');
        put('=');
        put_num(pr_nsel);
    }
    put(' ');
    put('b');
    put('=');
    put_num(pr_ms);
    // of it: the selection's and the build execution's ms
    put(' ');
    put('s');
    put('=');
    put_num(pr_ms_sel);
    put(' ');
    put('x');
    put('=');
    put_num(pr_ms_exec);
    // the selection's cap (the transactions fitted to the deadline)
    if pr_selcap > 0 {
        put(' ');
        put('c');
        put('=');
        put_num(pr_selcap);
    }
    // the stages (us): how it was built (0 here, 1 a forked child, 2
    // between messages), the selection's classification, lane nonce reads
    // and merge, the roots, the seal, the lanes read; then the time
    // node_propose took on this thread (the wait for a forked child and its
    // overlay's seal, or the whole build), the broadcast's, and an
    // outcome's computation at the epoch's last height
    vg_kv(bufaddr(vg_k_pre), 8, pr_pre);
    vg_kv(bufaddr(vg_k_cls), 8, pr_stg[PR_G_CLS]);
    vg_kv(bufaddr(vg_k_lres), 8, pr_stg[PR_G_LRES]);
    vg_kv(bufaddr(vg_k_mrg), 16, pr_stg[PR_G_MERGE]);
    vg_kv(bufaddr(vg_k_root), 8, pr_stg[PR_G_ROOT]);
    vg_kv(bufaddr(vg_k_seal), 8, pr_stg[PR_G_SEAL]);
    vg_kv(bufaddr(vg_k_lanes), 8, pr_stg[PR_G_LANES]);
    // the handler's fast lanes since the last line (node/handler_ft.tl):
    // 0x76 transactions run, and the nonce, fee and TIP-20 lanes' takes
    vg_kv(bufaddr(vg_k_fta), 8, hd_ft_take(0));
    vg_kv(bufaddr(vg_k_ftn), 8, hd_ft_take(1));
    vg_kv(bufaddr(vg_k_ftf), 8, hd_ft_take(2));
    vg_kv(bufaddr(vg_k_ftt), 8, hd_ft_take(3));
    // the state tables' probes past their first 1,024 cells since the last
    // line (exec/state.tl sx_p_far, store/state.tl st_p_far): about 0
    vg_kv(bufaddr(vg_k_far), 8, wadd(sx_far_take(), bk_state_far_take()));
    if vg_pace_ms > 0 {
        vg_kv(bufaddr(vg_k_pace), 8, vg_pace_ms);
    }
    if pr_pre == 1 {
        vg_kv(bufaddr(vg_k_hs), 8, pr_fx_hs);
    }
    if vg_pa_ms != U64_ALL {
        vg_kv(bufaddr(vg_k_pa), 8, vg_pa_ms);
    }
    vg_kv(bufaddr(vg_k_wait), 8, wu);
    vg_kv(bufaddr(vg_k_send), 8, su);
    if spv_role == 1 {
        vg_kv(bufaddr(vg_k_dr), 8, spv_l_drain);
    }
    if what == 1 {
        vg_kv(bufaddr(vg_k_oc), 8, ocu);
    }
    if what == 1 {
        vg_n_out_prop = wadd(vg_n_out_prop, 1);
        put(' ');
        put('o');
    } else if what == 2 {
        vg_n_log_prop = wadd(vg_n_log_prop, 1);
        put(' ');
        put('l');
    }
    vg_wall();
    put(10);
    flush();
    if vd_tr != 0 {
        vd_tr_ev('p', view, pr_nsel);
    }
    let sl2 = vt_len[s];
    rv_store(out, vt_rawb(s, sl2), sl2);
    rv_have(out);
    vg_spec_want(out, view);
    let e = sb_next % VD_NB;
    sb_len[e] = 0;
    let sl3 = vt_len[s];
    if sb_parse(e, vt_rawb(s, sl3), sl3) == 1 {
        sb_next = wadd(sb_next, 1);
        // as a peer's block: our own boundary block is a candidate (else
        // its finalization never enters the next epoch) and our own log
        // counts
        let sl4 = vt_len[s];
        vd_block_epoch(e, sk_now_ms(), vt_rawb(s, sl4), sl4);
    }
    return 1;
}

// --- epochs and the DKG (consensus/epoch.tl, dkg.tl, outcome.tl, vcfg.tl) ---
//
// Every committed block's extra data is kept (oc_keep): the epoch's dealer
// logs, which the boundary's outcome is computed over. A proposal at the
// epoch's last height carries that outcome (vg_outcome: the finalized logs,
// then those on the unfinalized chain to the parent, observed over the
// round; the next players and the rotation epoch read from the validator
// config at the parent's state); one in the rest of the epoch carries our
// signed dealer log once it is built at the midpoint (sx_validator's
// vd_deal_tick), until a committed block of the epoch carries it (Tempo's
// proposer does the same with its own log). A parent at the epoch's last
// height is re-proposed. A boundary block a peer proposes is valid only
// with the outcome we compute (as tempo's verify_boundary_outcome checks);
// when we cannot compute one we abstain (2), as tempo does.

var vg_va: [u8; 32];         // 20: the validator config V2 address
var vg_nx: [u8; OC_NEXTN];   // the next players' set
var vg_oc: [u8; EP_SCAP];    // the outcome of a boundary on vg_oc_par
var vg_oc_n: u64;
var vg_oc_ep: u64;
var vg_oc_par: [u8; 32];
var vgc_ep_on: u64;          // 1 once vg_ep_init ran
var vg_mylog_fin: u64;       // epoch + 1 whose committed blocks carry our log
var vg_n_repro: u64;
var vg_n_repro_prop: u64;
var vg_n_out_prop: u64;
var vg_n_log_prop: u64;
var vg_n_out_eq: u64;
var vg_n_out_ne: u64;
var vg_n_out_na: u64;
var vg_n_kept: u64;
var vg_m_pnoout: [u8; 48] = "P fail no-outcome view ";
var vg_m_oeq: [u8; 8] = "O ";

@once fn vg_ep_init() -> u64 {
    if vgc_ep_on != 0 {
        return 0;
    }
    vgc_ep_on = 1;
    let i = 0;
    while i < 20 fuel 20 {
        vg_va[i] = 0;
        i = i + 1;
    }
    vg_va[0] = 204;
    vg_va[1] = 204;
    vg_va[2] = 204;
    vg_va[3] = 204;
    vg_va[19] = 1;
    oc_init();
    return 0;
}

// consensus/vcfg.tl reads the validator config through the node's state.
@span(slot32, 32, out32, 32) fn vc_sload(slot32: u64, out32: u64) -> u64 {
    vg_ep_init();
    if vgl_state_sload(bufaddr(vg_va), slot32, out32) != IfRes.Ok {
        let i = 0;
        while i < 32 fuel 32 {
            mem_st8(out32, 32, i, 0);
            i = i + 1;
        }
    }
    return 0;
}

// Height of the block with digest d (held by the driver or the node, or
// the tip); U64_ALL when unknown.
fn vg_height(d: u64) -> BlockNum {
    let s = vt_find(d);
    if s < VT_N {
        return vt_num[s];
    }
    if vt_have_tip == 1 && mem_eq(d, bufaddr(vt_tip), 32) == 1 {
        return vt_tip_num;
    }
    let e = sb_find(d);
    if e < VD_NB && sb_num[e] != U64_ALL {
        return sb_num[e];
    }
    return U64_ALL;
}

// A committed block's extra data: kept for the outcome; our own log of the
// round seen on chain.
@span(b, n) fn vg_keep_block(b: u64, n: u64, d: u64) -> u64 {
    if ep_len == 0 || ep_hdr(b, n) == 0 || ep_h_xn == 0 {
        return 0;
    }
    let h = ep_h_num;
    if h == ep_last(ep_of(h)) {
        vg_bd_keep(ep_of(h), d, ep_hx(ep_h_xn), ep_h_xn);
        // the next epoch's identity, for the snapshot (node_stop)
        let hn = ep_h_xn;
        nfin_learn(ep_hx(hn), hn);
        return 0;
    }
    vg_ep_init();
    let kxn = ep_h_xn;
    vg_n_kept = wadd(vg_n_kept, oc_keep(h, ep_hx(kxn), kxn));
    // a log of the round the voter runs, committed after it entered the
    // epoch (the node commits catch-up blocks itself, not through the
    // voter's block path): the round needs it now (a reveal for a round we
    // missed); node_logs only feeds what was held at entry
    if dk_on == 1 && ep_of(h) == dk_epoch {
        let fxn = ep_h_xn;
        vg_n_fed = wadd(vg_n_fed, dk_on_log(ep_hx(fxn), fxn));
    }
    if ep_h_xn > 32 && dk_on == 1 && ep_of(h) == dk_epoch && mem_eq(ep_hx(ep_h_xn), bufaddr(vd_mypk), 32) == 1 {
        vg_mylog_fin = wadd(dk_epoch, 1);
    }
    return 0;
}

// The peers drivers/sx_validator.tl sends its early seed partials to (bit
// i: net/peers.tl's peer i): the gossip peers, every peer with "G *" or
// those the "G <key>" lines name (tempolang validators: a tempo validator
// drops a connection that sends on channel 6); none without a "G" line.
fn node_es_peers() -> u64 {
    if vg_g_all == 1 {
        return U64_ALL;
    }
    let m = 0;
    let j = 0;
    while j < vg_g_n fuel VG_GMAX {
        let i = np_index(vg_gkey(j));
        if i < 64 && i != np_me {
            m = m | (1 << i);
        }
        j = j + 1;
    }
    return m;
}

// A peer's ingress address from the validator config at the committed
// state ((ip << 16) | port, U64_ALL when unknown).
@total @span(key, 32) fn node_peer_addr(key: u64) -> u64 {
    return vc_ingress(key);
}

// The active validators at the committed state as a set encoding at out
// (consensus/vcfg.tl vc_players); their number, 0 when unknown.
@total @span(out, VC_PLEN) fn node_active(out: u64) -> u64 {
    return vc_players(out);
}

// A block of the node input (final): the last epoch boundary, where a
// validator without a share starts (the driver's vd_in_*).
@span(b, n) fn vg_input_boundary(b: u64, n: u64) -> u64 {
    if ep_len == 0 || ep_hdr(b, n) == 0 || ep_h_xn == 0 || ep_h_xn > VD_OCAP {
        return 0;
    }
    let h = ep_h_num;
    if h != ep_last(ep_of(h)) {
        return 0;
    }
    let ixn = ep_h_xn;
    ep_cpy(mem_sl(vd_inxp(), VD_OCAP, 0, ixn), ep_hx(ixn), ixn);
    vd_in_n = ep_h_xn;
    vd_in_ep = wadd(ep_of(h), 1);
    mem_copy(bufaddr(vd_in_dig), bh, 32);
    return 0;
}

// The validator's own block store (JOURNAL.blocks, net/bstore.tl), read
// at start after the node input: the blocks stored at the heights above the
// input's tip, while each one links to the tip, are committed as the node
// input's are (no certificate: every stored block is final, stored with a
// checked finalization, as the ancestor of one, or as committed here). A
// restart so resumes from its own last committed height whatever the node
// input (an RPC's cache, stale when the RPCs stalled or stopped) holds,
// instead of fetching every block since from its peers. Prints "node: from
// the block store <n> blocks <first>..<last>" when it committed any.
var vg_m_sr: [u8; 32] = " from the block store ";
var vg_m_srb: [u8; 16] = " blocks ";
var vg_m_srs: [u8; 32] = " block store replay stopped at ";
var vg_m_srk: [u8; 32] = " unkept (parent not the tip)";
var vg_sr_n: u64;

var vg_m_sdk: [u8; 40] = " disk state ahead of the block store ";

fn vg_store_replay() -> u64 {
    // STATE_FILES=disk2 and disk3: the node's store already holds the state of every
    // block up to sb; those blocks are anchored, not executed again
    let sb = sf_store_block();
    if bs_n == 0 || vt_have_tip == 0 {
        if sb > 0 {
            vga_puts(bufaddr(vg_m_node), 16);
            vga_puts(bufaddr(vg_m_sdk), 40);
            put_num(sb);
            put(10);
            flush();
            vd_die(64);
        }
        return 0;
    }
    let buf = nd_alloc(BS_HDR + BS_CMAX + BS_BMAX);
    let from = wadd(vt_tip_num, 1);
    let stop = 0;                // the height a stored block failed at (0: none)
    let stopc = 0;               // and its code
    let stopk = 0;               // 1: the voter kept it (verified, refused or not final)
    let k = 0;
    while k < 4294967296 fuel 4294967296 {
        k = k + 1;
        let h = wadd(vt_tip_num, 1);
        let e = bs_by_height(h);
        if e == U64_ALL || bs_read(e, buf, BS_HDR + BS_CMAX + BS_BMAX) == 0 {
            break;
        }
        let b = buf + BS_HDR + bs_cl;
        let n = bs_bl;
        mem_copy(bh, buf + 24, 32);
        let sd = mem_sl(buf, BS_HDR + BS_CMAX + BS_BMAX, 24, 32);
        if h <= sb {
            if vt_anchor(b, n) != 0 {
                stop = h;
                break;
            }
        } else {
            vt_node_block(bufaddr(vga_bh), b, n);
            vg_commit(sd, 0, h, 0, 0);
        }
        if vt_tip_num != h || mem_eq(vgc_v32(VT_N), sd, 32) == 0 {
            stop = h;
            stopc = vt_last_code;
            let s = vt_find(sd);
            if s < VT_N {
                stopk = 1;
                if stopc == 0 {
                    stopc = vt_code[s];     // refused as it was verified, not at its finalization
                }
            }
            break;
        }
        vg_sr_n = wadd(vg_sr_n, 1);
        vg_input_boundary(mem_sl(buf, BS_HDR + BS_CMAX + BS_BMAX, BS_HDR + bs_cl, n), n);
    }
    if sb > vt_tip_num {
        vga_puts(bufaddr(vg_m_node), 16);
        vga_puts(bufaddr(vg_m_sdk), 40);
        put_num(sb);
        put(10);
        flush();
        vd_die(64);
    }
    // a stored block that did not import (its execution or a root
    // differed: the voter's code), for a replay that checks a store
    // (scripts/engine/xe_box.sh verify)
    if stop != 0 {
        vga_puts(bufaddr(vg_m_node), 16);
        vga_puts(bufaddr(vg_m_srs), 32);
        put_num(stop);
        vga_puts(bufaddr(vg_m_code), 16);
        put_num(stopc);
        if stopk == 0 {
            vga_puts(bufaddr(vg_m_srk), 32);  // not kept: its parent is not the replayed tip
        }
        put(10);
        flush();
    }
    if vg_sr_n > 0 {
        vga_puts(bufaddr(vg_m_node), 16);
        vga_puts(bufaddr(vg_m_sr), 32);
        put_num(vg_sr_n);
        vga_puts(bufaddr(vg_m_srb), 16);
        put_num(from);
        put('.');
        put('.');
        put_num(vt_tip_num);
        put(10);
        flush();
    }
    return vg_sr_n;
}

// vg_commit's last step, for a commit with a certificate (its callers run
// it right after vg_commit).
@span(digest, 32, cert, certlen) fn vgc_cert(digest: u64, cert: u64, certlen: u64) -> u64 {
    if cert != 0 && certlen > 1 && VoteKind(mem_ld8(cert, certlen, 0)) == VoteKind.Finalize && vt_have_tip == 1 && mem_eq(vgc_v32(VT_N), digest, 32) == 1 {
        let e = bs_by_dig(digest);
        if e != U64_ALL && bs_ecl(e) == 0 {
            // the voter keeps only certificates its caller verified: their
            // bytes are among the ones cwv_cert checked last
            let ok = cwv_known(cert, certlen);
            if ok == 1 {
                rv_cert(ok, cert, certlen);
                vg_n_certs = wadd(vg_n_certs, 1);
            } else {
                vg_n_cert_unk = wadd(vg_n_cert_unk, 1);
            }
        }
    }
    return 0;
}

// A view we lead at height h of epoch e while we deal in its round and our
// log is not built yet (its acks are on their way: the epoch just began):
// 1 while the proposal should wait for it, at most VG_LOG_HOLD ms from the
// first time the voter asked for this view. Tempo's verify takes a
// dealer's log only in a block the dealer proposes, and the leader of each
// view is random, so a dealer whose only views come at the start of the
// epoch, before its acks are in, can never put its log on chain otherwise
// and the round fails. The hold stays well under the leader timeout, so
// the view is not nullified for it.
const VG_LOG_HOLD = 1200;
var vg_hold_view: View;
var vg_hold_at: u64;
var vg_n_hold: u64;
fn vg_log_hold(e: Epoch, h: u64, view: View) -> u64 {
    if dk_d_on == 0 || vd_dealt == 1 || dk_epoch != e || vd_hasshare == 0 {
        return 0;
    }
    if ep_of(h) != e || h >= ep_last(e) || vg_mylog_fin == wadd(e, 1) {
        return 0;
    }
    let now = sk_now_ms();
    if vg_hold_view != wadd(view, 1) {
        vg_hold_view = wadd(view, 1);
        vg_hold_at = now;
        vg_n_hold = wadd(vg_n_hold, 1);
    }
    if now < vg_hold_at {
        return 1;
    }
    if now - vg_hold_at < VG_LOG_HOLD {
        return 1;
    }
    return 0;
}

// Our signed log goes into a proposal at height h of epoch e: built,
// this epoch's round, not at the boundary, not yet on chain.
fn vg_can_log(e: u64, h: u64) -> u64 {
    if dk_d_on == 0 || vd_dealt == 0 || vd_dlogn == 0 || dk_epoch != e {
        return 0;
    }
    if ep_of(h) != e || h >= ep_last(e) || vg_mylog_fin == wadd(e, 1) {
        return 0;
    }
    return 1;
}

// The outcome a boundary block at height h (epoch e) on parent carries, at
// vg_oc (cached per parent); its length, 0 when it cannot be computed.
fn vg_outcome(parent: u64, e: u64, h: u64) -> u64 {
    vg_ep_init();
    if ep_len == 0 || dk_on == 0 || dk_epoch != e {
        return 0;
    }
    if vg_oc_n != 0 && vg_oc_ep == e && mem_eq(bufaddr(vg_oc_par), parent, 32) == 1 {
        return vg_oc_n;
    }
    let n = 0;
    if vt_have_tip == 0 || mem_eq(parent, bufaddr(vt_tip), 32) == 0 {
        let s = vt_find(parent);
        if s >= VT_N || vt_st[s] != VtSt.Valid {
            return 0;
        }
        n = vt_path(s);
        if n == VT_NONE || n == VT_DEPTH + VtSt.Invalid {
            return 0;
        }
    }
    // logs: the committed blocks', then the unfinalized chain's (oldest
    // first; a dealer's first log counts)
    oc_begin();
    oc_add_kept(e, h);
    let i = 0;
    while i < n && i < VT_DEPTH fuel VT_DEPTH {
        let c = vt_chain[i];
        if c < VT_N && vgc_hdr(c) == 1 && ep_h_xn > 0 && ep_of(ep_h_num) == e && ep_h_num < h {
            let axn = ep_h_xn;
            oc_add(ep_hx(axn), axn);
        }
        i = i + 1;
    }
    // the parent's state: next players, rotation epoch
    let ok = 1;
    if vt_at(n, 0, 0) != 0 {
        ok = 0;
    }
    let nn = 0;
    let rot = 0;
    if ok == 1 {
        nn = vc_players(bufaddr(vg_nx));
        rot = vc_rotation();
    }
    vt_rewind();
    if nn == 0 {
        return 0;
    }
    let full = 0;
    if rot == wadd(e, 1) {
        full = 1;
    }
    let len = oc_outcome(bufaddr(vg_oc), bufaddr(vd_cur), vd_curn, bufaddr(vg_nx), nn, full);
    if len == 0 {
        return 0;
    }
    vg_oc_n = len;
    vg_oc_ep = e;
    mem_copy(bufaddr(vg_oc_par), parent, 32);
    return len;
}

// A verified block at the epoch's last height must carry our outcome:
// 1 it does (or it is no boundary), 0 another one, 2 we cannot tell yet.
// Prints "O <height> eq|ne|na <selected dealers> <bytes>".
fn vg_check_boundary(parent: u64, digest: u64) -> u64 {
    if ep_len == 0 {
        return 1;
    }
    let s = vt_find(digest);
    if s >= VT_N {
        return 1;
    }
    let h = vt_num[s];
    let e = sx_hook_epoch;
    if h != ep_last(e) {
        return 1;
    }
    if vgc_hdr(s) == 0 {
        return 0;
    }
    let xn = ep_h_xn;
    let x = ep_hx(xn);
    let n = vg_outcome(parent, e, h);
    let r = 1;
    vga_puts(bufaddr(vg_m_oeq), 8);
    put_num(h);
    put(' ');
    if n == 0 {
        vg_n_out_na = wadd(vg_n_out_na, 1);
        r = 2;
        put('n');
        put('a');
    } else if n == xn && n <= EP_SCAP && mem_eq(bufaddr(vg_oc), x, n) == 1 {
        vg_n_out_eq = wadd(vg_n_out_eq, 1);
        put('e');
        put('q');
    } else {
        vg_n_out_ne = wadd(vg_n_out_ne, 1);
        r = 0;
        put('n');
        put('e');
    }
    put(' ');
    put_num(oc_nsel);
    put(' ');
    put_num(n);
    put('/');
    put_num(xn);
    put(10);
    flush();
    return r;
}



// --- epochs the node is ahead of the voter in -----------------------------------
//
// A node that commits blocks the voter has not finalized (the operator's
// RPC at start, a restart several epochs behind, the catch-up window)
// keeps what the voter needs to follow it epoch by epoch without walking
// back over the network: each committed boundary block (the epoch's last
// height: its digest and extra data, the next epoch's outcome; VG_NBD
// epochs) and every dealer log (oc_keep, not dropped for epochs at or
// above the voter's, node_floor).
//   node_floor(e)                 the voter's epoch: logs of e and above
//                                 are kept
//   node_logs(e) -> k             every kept dealer log of epoch e fed to
//                                 the DKG round (dk_on_log)
//   node_boundary(e, d, x, cap)   the committed boundary of epoch e: its
//                                 digest into d, its extra data into x;
//                                 the extra data's length, 0 when none
const VG_NBD = 1024;
const VG_BDCAP = 16384;
var vg_bd_ep: [u64; VG_NBD];
var vg_bd_n: [u64; VG_NBD];
var vg_bd_p: [u64; VG_NBD];     // each one's own allocation, vg_bd_c bytes
var vg_bd_c: [u64; VG_NBD];
var vg_bd_dig: u64;
var vg_n_bd: u64;

// vg_bd_dig and the buffers made with it, on first use.
@total @once fn vg_bd_dig_once() -> u64 {
    if vg_bd_dig == 0 {
        vg_bd_dig = nd_alloc(32 * VG_NBD);
    }
    return 0;
}

@mem_grow("vg_bd_p[i] regrows to xn rounded up to 2 KiB in the arena, which keeps every outgrown buffer: less than doubling (215), left for the block-path allocation work") fn vg_bd_keep(e: u64, d: u64, x: u64, xn: u64) -> u64 {
    if xn == 0 || xn > VG_BDCAP {
        return 0;
    }
    vg_bd_dig_once();
    let i = e % VG_NBD;
    if vg_bd_c[i] < xn {
        let c = (xn + 2047) & 0xfffffffffffff800;
        vg_bd_p[i] = nd_alloc(c);
        vg_bd_c[i] = c;
    }
    mem_copy(vg_bd_dig + 32 * i, d, 32);
    mem_copy(vg_bd_p[i], x, xn);
    vg_bd_ep[i] = e;
    vg_bd_n[i] = xn;
    vg_n_bd = wadd(vg_n_bd, 1);
    return 1;
}

@total fn node_floor(e: u64) -> u64 {
    oc_floor = e;
    return 0;
}

@total fn node_logs(e: u64) -> u64 {
    if ep_len == 0 {
        return 0;
    }
    oc_init();
    let k = 0;
    let i = 0;
    while i < OC_NK fuel OC_NK {
        let h = oc_kh[i];
        if oc_kn[i] != 0 && ep_of(h) == e && h < ep_last(e) {
            let kn = oc_kn[i];
            k = wadd(k, dk_on_log(oc_kp_of(i, kn), kn));
        }
        i = i + 1;
    }
    return k;
}

fn node_boundary(e: u64, d: u64, x: u64, cap: u64) -> u64 {
    vt_settle(VtSite.Bound);          // voter.tl vt_ds
    let i = e % VG_NBD;
    if vg_bd_n[i] == 0 || vg_bd_ep[i] != e || vg_bd_n[i] > cap {
        return 0;
    }
    mem_copy(d, vg_bd_dig + 32 * i, 32);
    mem_copy(x, vg_bd_p[i], vg_bd_n[i]);
    return vg_bd_n[i];
}

// --- catch-up (sx_validator's vd_sync over the resolver's rv_sy_*) ---------
//
// node_sync: the next height to fetch with its finalization (Finalized{h}),
// with the tip's digest at tip, when a finalization has waited VG_SY_WAIT
// ms for blocks we lack, or names a block known to be more than 2 heights
// above the tip; else 0. node_sync_commit commits one such block (the
// certificate was checked by the driver): 1 when it is the tip, or the tip
// is already past its height.
const VG_SY_WAIT = 500;
const VG_SY_STALL = 10000;
var vg_sy_since: u64;
var vg_synced: u64;
var vg_sy_run: u64;          // the window runs: no walks back by digest
var vg_sy_later: u64;        // a later epoch's finalization was seen
var vg_sy_lat_t: u64;
var vg_sy_lat_h: u64;

fn node_sync(tip: u64, now: u64) -> u64 {
    vt_settle(VtSite.Sync);           // voter.tl vt_ds
    vg_sy_run = 0;
    if vg_inrun == 0 || vt_have_tip == 0 || (vg_pfin_on == 0 && vg_sy_later == 0) {
        vg_sy_since = 0;
        return 0;
    }
    if vg_sy_since == 0 {
        vg_sy_since = now;
    }
    if vg_sy_later == 0 {
        let ph = vg_height(bufaddr(vga_pfin));
        if (now < vg_sy_since || now - vg_sy_since < VG_SY_WAIT) && (ph == U64_ALL || ph <= wadd(vt_tip_num, 2)) {
            return 0;
        }
    }
    vg_sy_run = 1;
    mem_copy(tip, bufaddr(vt_tip), 32);
    return wadd(vt_tip_num, 1);
}

// The voter (in epoch vep) verified a finalization of epoch later > vep:
// 1 when the node catches up over the window from its tip, the voter
// following it across the boundaries it commits (node_boundary); 0 when
// the voter should walk back instead: no tip, the boundary of vep already
// behind the tip but not kept, or VG_SY_STALL ms without the tip moving.
// later 0: the voter reached the network's epoch.
@total fn node_sync_later(vep: u64, later: u64, now: u64) -> u64 {
    if later == 0 {
        vg_sy_later = 0;
        return 0;
    }
    if vg_inrun == 0 || vt_have_tip == 0 || ep_len == 0 {
        vg_sy_later = 0;
        return 0;
    }
    let i = vep % VG_NBD;
    if vt_tip_num >= ep_last(vep) && (vg_bd_n[i] == 0 || vg_bd_ep[i] != vep) {
        vg_sy_later = 0;
        return 0;
    }
    if vg_sy_later == 0 || vt_tip_num > vg_sy_lat_h {
        vg_sy_later = 1;
        vg_sy_lat_t = now;
        vg_sy_lat_h = vt_tip_num;
        return 1;
    }
    if now > vg_sy_lat_t {
        if now - vg_sy_lat_t > VG_SY_STALL {
            vg_sy_later = 0;
            return 0;
        }
    }
    return 1;
}

@span(digest, 32, cert, certlen) fn node_sync_commit(digest: u64, h: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    vt_settle(VtSite.Syncc);          // voter.tl vt_ds
    if vt_have_tip == 1 && vt_tip_num >= h {
        return 1;
    }
    vg_commit(digest, epoch, view, cert, certlen);
    vgc_cert(digest, cert, certlen);
    if vt_have_tip == 1 && mem_eq(vgc_v32(VT_N), digest, 32) == 1 {
        vg_synced = wadd(vg_synced, 1);
        return 1;
    }
    return 0;
}

// --- snapshot (node/snap.tl) -------------------------------------------------

@span(path, pn) fn node_stop(path: u64, pn: u64) -> u64 {
    vt_settle(VtSite.Stop);           // voter.tl vt_ds
    if path == 0 || vg_anchored == 0 || vt_have_tip == 0 {
        return 0;
    }
    vt_rewind();
    snap_set_path(path, pn);
    return snap_write(ep_len);
}

// The legacy files val_glue calls into (each @legacy, not checked yet): one
// forwarder each, so the glue itself is checked and the trust is counted here.

@trusted("the state backend's sf_bl_root (node/state_full.tl, node/state_disk3.tl) is 0 or its 32-byte bloated root (bufaddr of a 32-byte global): the state files' root into the 32 bytes at out32, 0 when none was loaded") fn vgl_sf_bl_root(out32: u64) -> u64 {
    let r = sf_bl_root();
    if r == 0 {
        return 0;
    }
    st_cp32(out32, r);
    return 1;
}
fn vgl_state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 { vt_settle(VtSite.Sload); return state_sload(addr20, slot32, out32); }
@trusted("node/val_rpc.tl's vr_anchor of the vt_tip_len block bytes at vt_tip_raw (the voter's tip block, a pointer without a span)") fn vgl_vr_anchor(raw: u64, n: u64) -> u64 { return vr_anchor(raw, n); }

unitless vga_nap.ts "the address of a 16-byte struct timespec for nanosleep(2), not a timestamp";
unitless vg_bp_view "returns bp_cur's bit set of ended streams (bit 0, bit 1), not a view";
unitless node_propose.view "the consensus view as simplex hands it, left plain: it goes on to View parameters and to vg_spec_want's VgView (a view as the low part of an epoch's position), and no unit turns one into the other";
unitless vgb_bp_env.ts_ms "the proposal's ms timestamp, left plain: the body turns it into seconds (ts_ms / 1000) for imp_next_base_fee's Timestamp, a conversion no unit rule expresses";
