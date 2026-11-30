// A voting Simplex validator over src-tl/net: joins a Tempo validator set
// under one committee member's keys and votes with its BLS share.
//
//   sx_validator PORT SK SHARE GENESIS [SECONDS [JOURNAL [TMO_MS [VERBOSE [DROP3 [FETCH_MS [DROP1 [DROP1K [ALONE_MS]]]]]]]]]
//
// PORT is the member's registered consensus address (the others dial it),
// SK its ed25519 secret (hex), SHARE its signing.share file ("0x" index
// scalar), GENESIS the chain's genesis.json: the DKG polynomial and the
// players' keys come from its extraData (net_devnet ident shows them).
//
// Network (net/peers.tl): every member dials us, and we dial the members
// whose key sorts after ours (and all of them while we are no player), so
// two tempolang validators, which both only listen otherwise, connect
// once; each connection is authenticated with SAKE against the
// committee's keys. Channel 0 votes,
// 1 certificates (epoch-muxed), 3 broadcaster (proposed blocks), 6 pending
// transactions between tempolang validators (node_tx_in; tempo registers
// only channels 0..5 and drops a connection that sends on another, so a
// transaction is sent there only to the peers the node input names).
//
// Consensus (consensus/simplex.tl, one instance, elector V1): starts
// passive and follows certificates until the first finalization, then
// votes (in epoch 0 with no certificate seen after two timeouts it votes
// anyway: a genesis whose validators are mostly tempolang has no
// finalization until they do). Incoming votes count for the sender only (the signer field must be
// the authenticated sender's index); each is BLS-checked against the
// sender's share key while the loop is idle (a vote that fails marks the
// sender faulty and its later votes are dropped). Certificates are
// BLS-checked against the network identity before the voter sees them
// (once per view and kind). Own votes are signed with the share
// (consensus/sign.tl: vote and seed signatures) and journaled to JOURNAL
// (fdatasync) before they are sent, so a restart never votes twice in one
// view.
//
// Certificates (consensus/certs.tl): t votes of a kind for a view are
// assembled into a certificate, checked with cwv_cert, broadcast on channel
// 1 and fed to the voter (cct_drain, between handlers); the first verified
// certificate received for a (view, kind) is forwarded instead.
//
// Node hooks: node_verify checks the proposed block (from channel 3): its
// hash is the digest, its parent hash is the parent's digest and its
// TempoConsensusContext is (epoch, view, parent view, leader key); pending
// until the block arrives. node_certify accepts. node_propose builds
// nothing (no execution here: a view we lead times out and is nullified).
// node_finalized prints "F <view> <digest>".
//
// Fetching (net/resolver.tl, channel 4): a block node_verify has waited on
// for FETCH_MS (default 300) ms, or that a notarization or finalization names (after
// VD_FETCH_CERT ms, behind those), is asked
// for by digest (Block key) from one member at a time (another on timeout
// or error) and fed to the voter as a channel-3 block is; peers' requests
// are answered from the blocks held: the last ones received, verified
// notarizations by view, and the finalized blocks with their finalization
// certificates kept in JOURNAL.blocks (net/bstore.tl; Block, Finalized and
// Notarized keys). A notarize vote whose parent view holds no notarization
// here (nullified, or not seen) asks for the parent's Notarized key after
// VD_FETCH_CERT ms; the answer is BLS-checked and its block and
// notarization fed to the voter (a notarization of a view below the
// voter's anchor, at any distance, is a valid parent once every view after
// it is nullified). A block wanted that the store holds is read from it
// instead of fetched. Heights the store lacks below its highest (finalized
// while we were down, or before we joined) are backfilled in the
// background with Finalized{h} requests, whose finalizations are
// BLS-checked against the identity before they are stored. DROP3 = 1
// ignores channel 3 (every block then comes through fetching). DROP1, a
// mask of participant indices (bit i for participant i), is a fault for live
// tests: the channel-1 certificates of the kinds in DROP1K (bit 0
// notarization, 1 nullification, 2 finalization; default 5) are not sent
// to those members, so a member that hears no other peer has to fetch them
// over channel 2 (counted as "ch1 drop").
//
// Epochs (consensus/epoch.tl, consensus/dkg.tl): Tempo runs one Simplex
// instance per epoch of genesis config.epochLength blocks. Each block that
// arrives is parsed for its height and extra data: the last block of the
// epoch carries the next epoch's DKG outcome, the others a dealer's signed
// log (checked against the round and kept for the reveals it holds for us).
// When the voter finalizes that boundary block (or a verified certificate
// of a later epoch leads back to it through parent hashes, fetched over the
// resolver), the validator switches to the next epoch: participants and
// polynomial from the outcome, its identity for certificates, view 1's
// leader (epoch + 1) mod n, the epoch prefix on channels 0, 1 and 5, a new
// journal (JOURNAL.e<epoch>; epoch 0 keeps JOURNAL), and the share the DKG
// gave us. As a player of each reshare it verifies the dealings dealers
// send on channel 5, journals them (JOURNAL.dkg) and answers with its ack;
// at the boundary it combines the selected dealers' dealings (Lagrange at
// 0) and checks the share against the new polynomial; a failed round
// carries the Output and our share forward. Without one it follows the
// epoch as an observer. With a share it also deals in the epoch's round:
// each player gets its evaluation each second of the first half until it
// acks; the signed log is built at the midpoint (and checked), but no block
// carries it (a proposer includes only its own log). JOURNAL.epoch keeps the epoch, its
// boundary digest, outcome and share, so a restart resumes in the epoch it
// was in. Prints "E <epoch> <boundary digest> share|noshare" per epoch
// entered and "EPOCH <e> fin <n> mine <n> sent <n/z/f> ..." when one ends.
//
// VERBOSE 2 also prints each block's extra data ("X <height> <digest>
// <hex>") and each channel-5 message ("K <epoch> <sender key> <hex>"): the
// inputs drivers/epoch_dkg.tl replays.
//
// Removed by a reshare (no player of the epoch it entered after being
// one), it keeps following; once it has no peer, or no finalization fed,
// for ALONE_MS (default 20000) ms, the node writes its committed state to
// JOURNAL.snap (node_stop: node/snap.tl's format, which the RPC follower
// resumes from) and it exits 3.
//
// Prints "V <kind> <view>" per own vote sent and a stats line on stderr
// every 10 s; after SECONDS (default 60) the node writes JOURNAL.snap too,
// and it exits 0 when at least one view was finalized with our finalize
// vote in it.

var vd_hexd: [u8; 16] = "0123456789abcdef";
var vd_m_stat: [u8; 16] = "sx_validator:";
var vd_m_conn: [u8; 8] = " conn ";
var vd_m_view: [u8; 8] = " view ";
var vd_m_fin: [u8; 8] = " fin ";
var vd_m_out: [u8; 16] = " sent n/z/f ";
var vd_m_in: [u8; 16] = " votes in ";
var vd_m_bls: [u8; 24] = " bls ok/bad/batched ";
var vd_m_cert: [u8; 16] = " certs ok/bad ";
var vd_m_blk: [u8; 16] = " blocks ";
var vd_m_ver: [u8; 16] = " verify ok/no ";
var vd_m_ch: [u8; 16] = " ch3/ch4/oth ";
var vd_m_seed: [u8; 16] = " seeds ";
var vd_m_mk: [u8; 32] = " certs made n/z/f/fwd/bad ";
var vd_m_die: [u8; 32] = "sx_validator: fail ";
var vd_m_me: [u8; 32] = "sx_validator: participant ";
var vd_m_of: [u8; 8] = " of ";
var vd_m_act: [u8; 32] = "sx_validator: voting from view ";
var vd_extra: [u8; 16] = "extraData";
var vd_0x: [u8; 8] = "0x";
var vd_ns: [u8; 8] = "TEMPO";
var vd_nsp: [u8; 32];

var vd_me: u64;
var vd_n: u64;
var vd_keys: [u8; 512];
// Peer i's 32-byte key in vd_keys.
@span(return, 32) @pre(i < NP_MAX) fn vd_key(i: u64) -> u64 {
    return mem_sl(bufaddr(vd_keys), 512, 32 * i, 32);
}

// Peer i's 32-byte key (halts when i is past the peer table).
@span(return, 32) fn vd_keyp(i: u64) -> u64 {
    if i < NP_MAX {
        return vd_key(i);
    }
    rt_fatal(70);
    return vd_key(0);
}

var vd_spk: [u8; 1536];

var vd_faulty: [u64; 16];
var vd_epoch: u64;

var vd_m_use: [u8; 144] = "usage: sx_validator PORT SK SHARE|- GENESIS [SECONDS [JOURNAL [TMO_MS [VERBOSE [DROP3 [FETCH_MS [DROP1 [DROP1K [ALONE_MS]]]]]]]]]";
var vd_m_fetch: [u8; 64] = " fetch req/resp/err/tmo/bad/got/late/wantv ";
var vd_m_serve: [u8; 32] = " serve in/ok/err ";
var vd_m_sr: [u8; 64] = " sxres req/resp/err/tmo/bad/got/unres/fed/want ";
var vd_m_srs: [u8; 16] = " ch2 in/ok/err ";
var vd_fetch: u64;
const VD_FETCH_CERT = 1000;
var vd_wantv: u64;
var vd_drop3: u64;
var vd_drop1: u64;
var vd_drop1k: u64;
var vd_drop1n: u64;
var vd_m_d1: [u8; 16] = " ch1 drop ";
var vd_sent: [u64; 3];
var vd_vin: u64;
var vd_bls_ok: u64;
var vd_bls_bad: u64;
var vd_bls_skip: u64;
// votes proven by a certificate instead of their own check (in vd_bls_ok)
var vd_bls_cert: u64;
// votes left unchecked: their (view, kind) already had a certificate
var vd_bls_late: u64;
var vd_cert_ok: u64;
var vd_cert_bad: u64;
var vd_cert_dup: u64;
var vd_fin: u64;
var vd_fin_mine: u64;
var vd_ch3: u64;
// "sx_validator: rx3 from=<member> bytes=<n> first=<wall ms> rd_us=<us>
// q_us=<us>": a block's record began arriving (its first bytes read, wall
// clock ms), took rd_us to read to its end and waited q_us more to be handled
// (TL_RX3=1).
var vd_rx3_on: u64;
var vd_rx3_k: [u8; 8] = "TL_RX3=";
var vd_m_rx3: [u8; 32] = "sx_validator: rx3 from=";
var vd_m_rx3b: [u8; 8] = " bytes=";
var vd_m_rx3f: [u8; 8] = " first=";
var vd_m_rx3r: [u8; 8] = " rd_us=";
var vd_m_rx3q: [u8; 8] = " q_us=";
var vd_m_b3: [u8; 48] = " b3 sent/ahead_kb/max_kb/out_us/max_us ";
// TL_NETPROF=1 (net/peers.tl np_pf_*, which say what each bucket times):
// the stat line ends with, cumulative since the node started,
//   " netprof wall_us/tip W/T clock_ns C" (us since it turned on, the
//     node's tip height, one clock read in ns)
//   " excl_us seal/open/wr/rd/poll/frame ..." and " excl_n ..." the
//     exclusive buckets' us and calls (disjoint: they add up; poll holds
//     its wait)
//   " incl_us gsend/grecv/bp/ch3s/ch3r ...", " incl_n ..." the inclusive
//     buckets', and " incl_excl_us ..." the exclusive buckets' us inside
//     each, so incl_us - incl_excl_us is a bucket's own time
//   " bytes_in ch0-7 ..." and " bytes_out ch0-7 ..." message bytes per
//     channel (7: any other), out once per member queued
//   " sealed_all S at_ms M" every record sealed (each also in excl_n seal
//     now that outbound buffers wrap) and the wall clock (unix ms)
//   with TL_NSEND (net/peers.tl np_nq_stat), " nsend_us seal/wr/enq S/W/E"
//     and " nsend_n seal/wr/enq ...": the sender process's seals and
//     writes (off this thread; excl seal and wr here stay 0) and this
//     thread's enqueue (NP_PF_ENQ: framing straight into the ring, so
//     excl frame stays 0), and " nsend_sealed S" the records it sealed
var vd_m_np: [u8; 24] = " netprof wall_us/tip ";
var vd_m_np_c: [u8; 16] = " clock_ns ";
var vd_m_np_xu: [u8; 48] = " excl_us seal/open/wr/rd/poll/frame ";
var vd_m_np_xn: [u8; 40] = " excl_n seal/open/wr/rd/poll/frame ";
var vd_m_np_iu: [u8; 40] = " incl_us gsend/grecv/bp/ch3s/ch3r ";
var vd_m_np_in: [u8; 40] = " incl_n gsend/grecv/bp/ch3s/ch3r ";
var vd_m_np_il: [u8; 48] = " incl_excl_us gsend/grecv/bp/ch3s/ch3r ";
var vd_m_np_bi: [u8; 16] = " bytes_in ch0-7 ";
var vd_m_np_bo: [u8; 24] = " bytes_out ch0-7 ";
var vd_m_np_s: [u8; 16] = " sealed_all ";
var vd_m_np_w: [u8; 8] = " at_ms ";
var vd_m_nq_u: [u8; 32] = " nsend_us seal/wr/enq ";
var vd_m_nq_n: [u8; 32] = " nsend_n seal/wr/enq ";
var vd_m_nq_s: [u8; 16] = " nsend_sealed ";
var vd_m_np_f: [u8; 16] = " netflt rd/seal ";
var vd_m_np_fs: [u8; 16] = " netflt_store ";
var vd_pf_fst: u64;
// TL_NSEND (net/peers.tl np_nq_stat), on every stat line: frames dropped
// (a member's full outbound buffer in the sender, or the full ring here),
// members dropped as stuck, members the sender gave up (stuck or a failed
// write), frames the full ring refused, the sender's sleeps, its sleeps
// that timed out with entries waiting (lost wake-ups) and the wake-ups this
// thread sent it (eventfd writes)
var vd_m_nq: [u8; 48] = " nsend drops/stuck/dead/full/sleeps/lost/kicks ";
// and " nsend_senders/faults/wraps S/F/W": the sender processes, their
// minor page faults since their start-up (0 in a steady state: nothing is
// allocated or first touched after it) and their outbound buffers' wraps
var vd_m_nq2: [u8; 32] = " nsend_senders/faults/wraps ";
@pre(a < 11 && b <= 11) fn vd_np_us(a: u64, b: u64) -> u64 {
    let i = a;
    while i < b fuel 11 {
        if i > a {
            na_eput(47);
        }
        na_enum(np_pf_us[i]);
        i = i + 1;
    }
    return 0;
}
@pre(a < 11 && b <= 11) fn vd_np_n(a: u64, b: u64) -> u64 {
    let i = a;
    while i < b fuel 11 {
        if i > a {
            na_eput(47);
        }
        na_enum(np_pf_n[i]);
        i = i + 1;
    }
    return 0;
}
fn vd_np_stats() -> u64 {
    let now = sk_now_us();
    na_eputs(bufaddr(vd_m_np), 24);
    na_enum(wsub(now, np_pf_t0));
    na_eput(47);
    na_enum(np_pf_tip);
    na_eputs(bufaddr(vd_m_np_c), 16);
    na_enum(np_pf_cns);
    na_eputs(bufaddr(vd_m_np_xu), 48);
    vd_np_us(0, 6);
    na_eputs(bufaddr(vd_m_np_xn), 40);
    vd_np_n(0, 6);
    na_eputs(bufaddr(vd_m_np_iu), 40);
    vd_np_us(6, 11);
    na_eputs(bufaddr(vd_m_np_in), 40);
    vd_np_n(6, 11);
    na_eputs(bufaddr(vd_m_np_il), 48);
    let i = 6;
    while i < 11 fuel 5 {
        if i > 6 {
            na_eput(47);
        }
        na_enum(np_pf_il[i]);
        i = i + 1;
    }
    na_eputs(bufaddr(vd_m_np_bi), 16);
    let c = 0;
    while c < 8 fuel 8 {
        if c > 0 {
            na_eput(47);
        }
        na_enum(np_pf_bi[c]);
        c = c + 1;
    }
    na_eputs(bufaddr(vd_m_np_bo), 24);
    c = 0;
    while c < 8 fuel 8 {
        if c > 0 {
            na_eput(47);
        }
        na_enum(np_pf_bo[c]);
        c = c + 1;
    }
    na_eputs(bufaddr(vd_m_np_s), 16);
    na_enum(np_sent);
    na_eputs(bufaddr(vd_m_np_w), 8);
    na_enum(now / 1000);
    // minor faults: this process's np_read calls, the senders' batches
    // (net/peers.tl np_pf_frd, np_nq_stat 16; 0 without senders)
    na_eputs(bufaddr(vd_m_np_f), 16);
    na_enum(np_pf_frd);
    na_eput(47);
    na_enum(np_nq_stat(16));
    na_eputs(bufaddr(vd_m_np_fs), 14);
    na_enum(vd_pf_fst);
    if np_nq == 1 {
        na_eputs(bufaddr(vd_m_nq_u), 32);
        na_enum(np_nq_stat(0));
        na_eput(47);
        na_enum(np_nq_stat(2));
        na_eput(47);
        na_enum(np_pf_us[NP_PF_ENQ]);
        na_eputs(bufaddr(vd_m_nq_n), 32);
        na_enum(np_nq_stat(1));
        na_eput(47);
        na_enum(np_nq_stat(3));
        na_eput(47);
        na_enum(np_pf_n[NP_PF_ENQ]);
        na_eputs(bufaddr(vd_m_nq_s), 16);
        na_enum(np_nq_stat(7));
    }
    return 0;
}
@total fn vd_div(a: u64, b: u64) -> u64 {
    if b == 0 {
        return 0;
    }
    return a / b;
}
fn vd_rx3(n: u64) -> u64 {
    if vd_rx3_on == 0 {
        return 0;
    }
    let now = sk_now_us();
    let f = np_rx3_first;
    let d = np_rx3_done;
    na_eputs(bufaddr(vd_m_rx3), 23);
    na_enum(np_from);
    na_eputs(bufaddr(vd_m_rx3b), 7);
    na_enum(n);
    na_eputs(bufaddr(vd_m_rx3f), 7);
    na_enum(f / 1000);
    na_eputs(bufaddr(vd_m_rx3r), 7);
    na_enum(wsub(d, f));
    na_eputs(bufaddr(vd_m_rx3q), 6);
    na_enum(wsub(now, d));
    na_eput(10);
    na_eflush();
    return 0;
}
// The main loop's time (us), printed on the stat line as "loop ms": per
// channel (0-6, 7 any other) the poll that returned its message and its
// handling, then polls with no message (waits), node_intake, node_idle
// (the mempool pump, gossip out), the rest of each turn and all of it.
const VD_LU = 21;
var vd_lu: [u64; 21];
var vd_m_lu: [u8; 64] = " loop ms poll ch0-7/handle ch0-7/wait/intake/idle/rest/all ";
fn vd_lu_add(i: u64, d: u64) -> u64 {
    if i < VD_LU {
        vd_lu[i] = wadd(vd_lu[i], d);
    }
    return 0;
}
var vd_ch4: u64;
var vd_choth: u64;
var vd_blocks: u64;
var vd_ver_ok: u64;
var vd_ver_no: u64;
var vd_active_from: u64;
var vd_verbose: u64;
var vd_restored: u64;
var vd_nmsg: u64;
// Messages handled in a row before transaction intake gets its slice
// anyway (main), and the longest loop turn since the last stats line (ms,
// the network wait not counted).
const VD_BURST = 8;
var vd_busy_max: u64;
var vd_m_busy: [u8; 16] = " busy_max_ms ";

// Epochs: the current epoch's outcome (participants, polynomial, the DKG
// round it runs), the next one's once its boundary block arrived.
const VD_OCAP = 32768;
var vd_m_ep: [u8; 8] = "EPOCH ";
var vd_m_epf: [u8; 8] = " fin ";
var vd_m_epm: [u8; 8] = " mine ";
var vd_m_eps: [u8; 8] = " sent ";
var vd_m_epd: [u8; 64] = " dkg dealings/acks/bad/logs/logbad/ourack/rev/usedrev ";
var vd_m_why: [u8; 32] = "sx_validator: no share, reason ";
var vd_m_chase: [u8; 64] = "sx_validator: behind; walking back from a later epoch's block";
var vd_m_eps2: [u8; 16] = " epochs ";
var vd_m_track: [u8; 32] = "sx_validator: tracking peer ";
var vd_m_join: [u8; 64] = "sx_validator: no share; following from epoch ";
var vd_m_left: [u8; 64] = "sx_validator: not a player or next player of epoch ";
var vd_m_left2: [u8; 32] = "; removed, following";
var vd_m_alone: [u8; 64] = "sx_validator: removed, no peers or progress for ";
var vd_m_alone2: [u8; 48] = " ms; following from the RPC";
// The node input's last epoch boundary (node_start of node/val_glue.tl
// fills it): a validator without a share starts in the epoch it begins
// (vd_in_ep, its outcome at vd_in_x, the boundary block's digest).
var vd_in_ep: u64;
var vd_in_n: u64;
var vd_in_x: [u8; VD_OCAP];
@span(return, VD_OCAP) fn vd_inxp() -> u64 {
    return bufaddr(vd_in_x);
}
var vd_in_dig: [u8; 32];
// we were a player of an epoch entered (a later one without us: removed)
var vd_was_player: u64;
// removed (vd_gone): no connected peer, or no finalization fed, for
// vd_alone_ms (ALONE_MS, default 20000): the node writes JOURNAL.snap
// (node_stop), then exit 3, and the launcher follows from an RPC from
// that snapshot instead
var vd_alone_ms: u64;
var vd_spath: u64;           // JOURNAL.snap (0: no journal)
var vd_t_snap: [u8; 8] = "snap";
var vd_gone: u64;
var vd_alone_t: u64;
var vd_alone_p: u64;
// dial the unconnected peers (node_peer_addr) whose key sorts after ours,
// or every peer while we are no player: at most one attempt per peer per
// VD_DIAL_MS, doubling after each failure up to VD_DIAL_MAX while we are a
// player (a dial blocks the loop for up to a second on a peer that is
// partitioned or stopped); entering an epoch dials again at once
const VD_DIAL_MS = 5000;
const VD_DIAL_MAX = 60000;
const VD_DIAL_TICK = 1000;
var vd_dial_last: u64;
var vd_dial_at: [u64; 16];
var vd_dial_bo: [u64; 16];
var vd_m_dial: [u8; 32] = "sx_validator: dialed peer ";
var vd_t_e: [u8; 4] = "e";
var vd_t_dkg: [u8; 4] = "dkg";
var vd_t_ep: [u8; 8] = "epoch";
var vd_epochlen: [u8; 16] = "epochLength";
var vd_cur: [u8; VD_OCAP];
@range(VD_OCAP) var vd_curn: u64;
var vd_nxt: [u8; VD_OCAP];
@range(VD_OCAP) var vd_nxtn: u64;
var vd_nxt_dig: [u8; 32];
var vd_bound: [u8; 32];
var vd_t: u64;
var vd_poly: u64;
var vd_pcn: u64;
var vd_hasshare: u64;
var vd_pmap: [u64; 16];
@capacity(NP_MAX, drop) var vd_npeer: u64;
var vd_mypk: [u8; 32];
var vd_sk: u64;
var vd_tmo: u64;
var vd_jpath: u64;
var vd_dpath: u64;
var vd_epath: u64;
var vd_epathn: u64;          // vd_epath's byte length (ep_pathn)
var vd_epb: [u8; 8224];
var vd_lb: [u8; 32];
var vd_skb: [u8; 32];
var vd_shb: [u8; 256];
var vd_suf: [u8; 16];
var vd_raw: [u8; 40];
var vd_gen: [u8; 32];
var vd_spb: [u8; 8224];       // vd_spath's bytes
var vd_spathn: u64;           // vd_spath's byte length (0: no journal)

// ep_path(base, bsn, tag, tsn, U64_ALL) built in vd_epb ("base.tag",
// zero-padded to ep_path's length): that length, 0 when too long.
@span(base, bsn, tag, tsn) fn vd_mkpath(base: u64, bsn: u64, tag: u64, tsn: u64) -> u64 {
    return vd_mkpathb(bufaddr(vd_epb), base, bsn, tag, tsn);
}

// The same path built in the 8224 bytes at dst.
@span(dst, 8224, base, bsn, tag, tsn) fn vd_mkpathb(dst: u64, base: u64, bsn: u64, tag: u64, tsn: u64) -> u64 {
    let bn = ep_strlen(base, bsn);
    let tn = ep_strlen(tag, tsn);
    if bn > 4096 || tn > 4096 {
        return 0;
    }
    let pn = bn + tn + 32;
    let d = mem_sl(dst, 8224, 0, pn);
    let i = 0;
    while i < pn fuel 8224 {
        ep_put8(d, pn, i, 0);
        i = i + 1;
    }
    i = 0;
    while i < bn fuel 4096 {
        ep_put8(d, pn, i, ep_get8(base, bsn, i));
        i = i + 1;
    }
    ep_put8(d, pn, bn, 46);
    i = 0;
    while i < tn fuel 4096 {
        ep_put8(d, pn, bn + 1 + i, ep_get8(tag, tsn, i));
        i = i + 1;
    }
    return pn;
}

// The epoch journal's path (its n bytes in vd_epb).
@span(return, n) fn vd_eps(n: u64) -> u64 {
    return mem_sl(bufaddr(vd_epb), 8224, 0, n);
}

// node_stop on JOURNAL.snap (vd_spb's vd_spathn bytes; 0, 0 with no journal).
fn vd_snap_stop() -> u64 {
    let n = vd_spathn;
    if vd_spath == 0 {
        return 0;   // node_stop(0) does nothing
    }
    return vd_node_stop(mem_sl(bufaddr(vd_spb), 8224, 0, n), n);
}

// The full-state node's hooks (node/val_glue.tl, checked).
fn vd_node_sync(tip: u64, now: u64) -> u64 { return node_sync(tip, now); }
@span(d, 32, c, cl) fn vd_node_commit(d: u64, h: u64, e: u64, v: u64, c: u64, cl: u64) -> u64 { return node_sync_commit(d, h, e, v, c, cl); }
fn vd_node_boundary(e: u64, d: u64, x: u64, cap: u64) -> u64 { return node_boundary(e, d, x, cap); }
@span(path, pn) fn vd_node_stop(path: u64, pn: u64) -> u64 { return node_stop(path, pn); }
fn vd_node_start(gen: u64) -> u64 { return node_start(gen); }
fn vd_node_intake(now: u64) -> u64 { return node_intake(now); }
fn vd_node_idle(now: u64) -> u64 { return node_idle(now); }
@span(p, n) fn vd_node_tx_in(p: u64, n: u64) -> u64 { return node_tx_in(p, n); }

// Whether genesis byte p is a quote, colon or space.
@span(g, gn) fn vd_gq(g: u64, gn: u64, p: u64) -> u64 {
    let c = ep_get8(g, gn, p);
    if c == 34 || c == 58 || c == 32 {
        return 1;
    }
    return 0;
}
const VD_JCAP = 4096;       // vd_jbuf's bytes
var vd_jbuf: [u8; 4096];    // the journal path (argv 6), 0-terminated
var vd_chase_on: u64;
var vd_sy_later: u64;        // a later epoch the node catches up to over the window
var vd_bdd: [u8; 32];             // 32: a boundary the node committed
var vd_bdx: [u8; VD_OCAP];             // its extra data (VD_OCAP)
var vd_bd_node: u64;         // epochs entered from the node's boundaries
var vd_logs_node: u64;       // dealer logs taken from the node's blocks
var vd_m_later: [u8; 64] = "sx_validator: behind; catching up over the window from epoch ";
var vd_chase: [u8; 32];
var vd_epochs: u64;
var vd_eother: u64;
var vd_ep_fin: u64;
var vd_ep_mine: u64;
var vd_ep_sent: [u64; 3];
var vd_ep_h: u64;
var vd_ch5: u64;
var vd_dealt: u64;
var vd_deal_last: u64;
var vd_dlog: [u8; 65536];
var vd_dlogn: u64;           // our signed log once built (our proposals carry it)
var vd_m_deal: [u8; 64] = "sx_validator: dealt in epoch ";
var vd_m_dacks: [u8; 16] = " acks ";
var vd_m_dlog: [u8; 32] = " log bytes ";
var vd_m_dath: [u8; 16] = " at height ";
var vd_m_epn: [u8; 16] = " epoch ";
var vd_m_dkg: [u8; 32] = " dkg ch5/deal/ack/logs/ourack ";
var vd_mk: [u8; 96];
var vd_jcur: u64;
var vd_jcsel: u64;           // 1: vd_jcur is vd_jcb (an epoch's journal)
var vd_jcb: [u8; 8224];

// The current journal's path: vd_jcb, or vd_jbuf (4096 bytes each at least).
@span(return, 4096) fn vd_jcurp() -> u64 {
    if vd_jcsel == 1 {
        return mem_sl(bufaddr(vd_jcb), 8224, 0, 4096);
    }
    return mem_sl(bufaddr(vd_jbuf), VD_JCAP, 0, 4096);
}

// ep_path(vd_jbuf, VD_JCAP, "e", 4, e) built in vd_jcb ("base.e<e>",
// zero-padded): 1, or 0 when the base is too long.
fn vd_jpath_e(e: u64) -> u64 {
    let base = bufaddr(vd_jbuf);
    let bn = ep_strlen(base, VD_JCAP);
    if bn > 4096 {
        return 0;
    }
    let pn = bn + 32;
    let d = mem_sl(bufaddr(vd_jcb), 8224, 0, pn);
    let i = 0;
    while i < pn fuel 8224 {
        ep_put8(d, pn, i, 0);
        i = i + 1;
    }
    i = 0;
    while i < bn fuel 4096 {
        ep_put8(d, pn, i, ep_get8(base, VD_JCAP, i));
        i = i + 1;
    }
    ep_put8(d, pn, bn, 46);
    ep_put8(d, pn, bn + 1, 101);
    // e's decimal digits (m of them), least significant last
    let m = 0;
    let v = e;
    while m < 24 && (m == 0 || v > 0) fuel 24 {
        v = v / 10;
        m = m + 1;
    }
    v = e;
    let j = 0;
    while j < m && j < 24 fuel 24 {
        ep_put8(d, pn, wsub(bn + 1 + m, j), 48 + v % 10);
        v = v / 10;
        j = j + 1;
    }
    return 1;
}
var vd_share: [u8; 32];
const VD_DCAP = 1048576;
var vd_dbuf: [u8; VD_DCAP];

fn vd_die(code: u64) -> ! {
    na_eputs(bufaddr(vd_m_die), 32);
    na_enum(code);
    na_eput(10);
    na_eflush();
    exit(1);
    return 0;
}

// The n bytes at a as lowercase hex on stdout (n at most 2^20: halts beyond,
// where the old loop ran out of fuel).
@total @span(a, n) fn vd_puthex(a: u64, n: u64) -> u64 {
    if n > 1048576 {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 1048576 {
        let b = mem_ld8(a, n, i);
        put(vd_hexd[(b >> 4) & 15]);
        put(vd_hexd[b & 15]);
        i = i + 1;
    }
    return 0;
}

// The first offset at or after from where the 0-terminated literal lit
// (an ln-byte array) starts in buf[0..n); U64_ALL when none.
@span(buf, n, lit, ln) @pre(n <= 16777216 && ln <= 256) fn vd_find(buf: u64, n: u64, from: u64, lit: u64, ln: u64) -> u64 {
    let m = 0;
    while m < ln && load8(lit + m) != 0 fuel 256 {
        m = m + 1;
    }
    let i = from;
    while i < n fuel 16777216 {
        let j = 0;
        while j < m fuel 256 {
            if j >= n - i {
                break;
            }
            if ep_get8(buf, n, i + j) != ep_get8(lit, ln, j) {
                break;
            }
            j = j + 1;
        }
        if j == m {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}

// --- blocks (channel 3): the RLP execution block, TempoHeader ---------------

const VD_NB = 64;
var sb_len: [u64; VD_NB];
var sb_epoch: [u64; VD_NB];
var sb_view: [u64; VD_NB];
var sb_pview: [u64; VD_NB];
var sb_ctx: [u64; VD_NB];
var sb_num: [u64; VD_NB];
var sb_dig: [u8; 2048];
var sb_parent: [u8; 2048];
var sb_prop: [u8; 2048];

// The block-table mappings vd_init makes (their only assignments, sizes fixed).
const VD_SBN = 2048;   // 32 * VD_NB
@span(return, VD_SBN) fn sb_digp() -> u64 {
    return bufaddr(sb_dig);
}
@span(return, VD_SBN) fn sb_parentp() -> u64 {
    return bufaddr(sb_parent);
}
@span(return, VD_SBN) fn sb_propp() -> u64 {
    return bufaddr(sb_prop);
}
var sb_next: u64;

// Block e's digest, parent and proposal digest (32 bytes each).
@span(return, 32) @pre(e < VD_NB) fn sb_digs(e: u64) -> u64 {
    return mem_sl(bufaddr(sb_dig), VD_SBN, 32 * e, 32);
}
@span(return, 32) @pre(e < VD_NB) fn sb_pars(e: u64) -> u64 {
    return mem_sl(bufaddr(sb_parent), VD_SBN, 32 * e, 32);
}
@span(return, 32) @pre(e < VD_NB) fn sb_props(e: u64) -> u64 {
    return mem_sl(bufaddr(sb_prop), VD_SBN, 32 * e, 32);
}

// The 32 bytes the RLP reader's rd_off points at, inside the block b
// (n bytes): halts unless they lie in it.
@span(b, n, return, 32) fn sb_rd32(b: u64, n: u64) -> u64 {
    return mem_sl(b, n, wsub(rd_off, b), 32);
}

// Parse block bytes into cache entry e; 1 ok.
@span(b, n) @pre(e < VD_NB) fn sb_parse(e: u64, b: u64, n: u64) -> u64 {
    if rlp_list(b, b + n) != 0 {
        return 0;
    }
    let lim = rd_end;
    let hs = rd_off;
    if rlp_list(hs, lim) != 0 {
        return 0;
    }
    let he = rd_end;
    // the header's bytes, as a span inside the block
    let hn = wsub(he, hs);
    keccak256(mem_sl(b, n, wsub(hs, b), hn), hn, sb_digs(e));
    let p = rd_off;
    let f = 0;
    while f < 3 fuel 3 {
        if rlp_uint(p, he, 32) != 0 {
            return 0;
        }
        p = rd_end;
        f = f + 1;
    }
    if rlp_list(p, he) != 0 {
        return 0;
    }
    let ee = rd_end;
    if rlp_fixed(rd_off, ee, 32) != 0 {
        return 0;
    }
    rlp_copy(sb_pars(e), sb_rd32(b, n), 32);
    p = ee;
    sb_ctx[e] = 0;
    if p < he {
        if rlp_list(p, he) != 0 {
            return 0;
        }
        let ce = rd_end;
        p = rd_off;
        if rlp_u64(p, ce) != 0 {
            return 0;
        }
        sb_epoch[e] = rd_val;
        p = rd_end;
        if rlp_u64(p, ce) != 0 {
            return 0;
        }
        sb_view[e] = rd_val;
        p = rd_end;
        if rlp_u64(p, ce) != 0 {
            return 0;
        }
        sb_pview[e] = rd_val;
        p = rd_end;
        if rlp_fixed(p, ce, 32) != 0 {
            return 0;
        }
        rlp_copy(sb_props(e), sb_rd32(b, n), 32);
        sb_ctx[e] = 1;
    }
    sb_len[e] = n;
    return 1;
}

@total @span(d, 32) fn sb_find(d: u64) -> u64 {
    let e = 0;
    while e < VD_NB fuel VD_NB {
        if sb_len[e] != 0 && ns_eq(cw_win(sb_digp(), VD_SBN, 32 * e, 32), d, 32) == 1 {
            return e;
        }
        e = e + 1;
    }
    return U64_ALL;
}

// --- node hooks: consensus/hooks_stub.tl (or node/val_glue.tl) ---------------

// Argument ai (sys_argv) copied into the dn bytes at dst with its 0; halts
// when it does not fit.
@span(dst, dn) fn vd_argcpy(ai: u64, dst: u64, dn: u64) -> u64 {
    let src = sys_argv(ai);
    let sn = sys_n;
    if sn > 4096 {
        rt_fatal(70);
    }
    let i = 0;
    while i < dn && i <= sn && i < 4097 fuel 1048576 {
        let c = load8(src + i);
        store8(dst + i, c);
        if c == 0 {
            return i;
        }
        i = i + 1;
    }
    rt_fatal(70);
    return 0;
}

// The file at path into dst (at most cap bytes), or U64_ALL when absent.
@span(dst, cap) fn vd_read_opt(path: u64, dst: u64, cap: u64) -> u64 {
    let fd = sys_open(path, 0, 0);
    if sk_bad(fd) {
        return U64_ALL;
    }
    let n = 0;
    let it = 0;
    while n < cap && it < 1048576 fuel 1048576 {
        it = it + 1;
        let r = syscall6(SYS_READ, fd, dst + n, cap - n, 0, 0, 0);
        if sk_bad(r) || r == 0 {
            break;
        }
        if r > cap - n {
            rt_fatal(70);
        }
        n = n + r;
    }
    sys_close(fd);
    return n;
}

// --- journal ------------------------------------------------------------------

var jr_fd: u64;

@span(addr, len) fn journal_persist(addr: u64, len: u64) -> u64 {
    if jr_fd == 0 {
        return 0;
    }
    let k = 0;
    let it = 0;
    while k < len && it < 1024 fuel 1024 {
        it = it + 1;
        let r = sys_write_part(jr_fd, addr, k, len);
        if sk_bad(r) || r == 0 || r > len - k {
            vd_die(40);
            return 0;
        }
        k = k + r;
    }
    // fdatasync: a vote whose record may not be durable is never sent
    if sk_bad(dkx_fdatasync(jr_fd)) {
        vd_die(42);
    }
    return 0;
}

// PATH.tmp (path is NUL-terminated) into vd_jtmp, and the directory part of
// PATH ("." when none) into vd_jdir.
var vd_jtmp: [u8; 4104];
var vd_jdir: [u8; 4104];
@span(path, 4096) fn jr_paths(path: u64) -> u64 {
    let n = 0;
    let sl = U64_ALL;
    while n < 4096 && load8(path + n) != 0 fuel 4096 {
        vd_jtmp[n] = load8(path + n);
        vd_jdir[n] = load8(path + n);
        if load8(path + n) == 47 {
            sl = n;
        }
        n = n + 1;
    }
    vd_jtmp[n] = 46;
    vd_jtmp[n + 1] = 116;
    vd_jtmp[n + 2] = 109;
    vd_jtmp[n + 3] = 112;
    vd_jtmp[n + 4] = 0;
    if sl == U64_ALL {
        vd_jdir[0] = 46;
        vd_jdir[1] = 0;
    } else if sl == 0 {
        vd_jdir[1] = 0;
    } else if sl < 4096 {
        vd_jdir[sl] = 0;
    }
    return 0;
}

// Keep only the records of views at or after v - SX_W (in memory and on
// disk). The kept records go to PATH.tmp, made durable and renamed over the
// journal (then the directory is synced), so a crash at any point leaves
// either the whole old journal or the whole new one: truncating the journal
// in place would lose every vote of the window to a crash before the
// rewrite is durable, and the restarted voter could vote twice in a view.
fn jr_compact() -> u64 {
    let path = vd_jcurp();
    let base = sx_jbuf_m();
    let v0 = 0;
    let sv = sx_view[0];
    if sv > SX_W {
        v0 = sv - SX_W;
    }
    // own votes of the window, then the anchors as they stand
    let w = sx_compact(0, v0);
    if w > SX_JBN {
        vd_die(41);
        return 0;
    }
    jr_paths(path);
    // O_WRONLY|O_CREAT|O_TRUNC
    let fd = sys_open(bufaddr(vd_jtmp), 577, 420);
    if sk_bad(fd) {
        vd_die(41);
    }
    let old = jr_fd;
    jr_fd = fd;
    journal_persist(base, w);
    if sk_bad(ep_rename(bufaddr(vd_jtmp), path)) {
        vd_die(43);
    }
    // O_RDONLY|O_DIRECTORY, fsync: the rename itself is durable
    let dfd = sys_open(bufaddr(vd_jdir), 65536, 0);
    if sk_bad(dfd) || sk_bad(ep_fsync(dfd)) {
        vd_die(44);
    }
    sys_close(dfd);
    sys_close(old);
    return w;
}

// --- votes --------------------------------------------------------------------

// Ring of received votes awaiting their BLS check: signer + bytes.
const VD_VQ = 256;
const VD_VREC = 192;
var vq_len: [u64; VD_VQ];
var vq_from: [u64; VD_VQ];
var vq_buf: [u8; 49152];
var vq_head: u64;
var vq_tail: u64;

@span(m, n) fn vq_push(from: u64, m: u64, n: u64) -> u64 {
    if n > VD_VREC {
        return 0;
    }
    if wsub(vq_head, vq_tail) >= VD_VQ {
        vq_tail = wadd(vq_tail, 1);
        vd_bls_skip = wadd(vd_bls_skip, 1);
    }
    let e = vq_head % VD_VQ;
    sx_copy(mem_sl(bufaddr(vq_buf), 49152, VD_VREC * e, n), m, n);
    vq_len[e] = n;
    vq_from[e] = from;
    vq_head = wadd(vq_head, 1);
    return 1;
}

// BLS-check queued votes; 1 when one was taken. The votes still needing a
// check among the oldest few (up to CWV_VBMAX) go as one batch (consensus/
// verify.tl cwv_vb_*: one Miller loop and one final exponentiation for
// all); a failed batch, or a single vote, is checked one by one, so each
// vote's verdict (and a faulty sender) is the one-by-one one. VD_VBATCH 0
// checks one vote per call, one by one, as before.
const VD_VBATCH = 1;
var vq_be: [u64; 4];
var vd_bls_bat: u64;              // batches that verified
var vd_bls_batn: u64;             // votes they verified
fn vq_check() -> u64 {
    if vq_tail == vq_head {
        return 0;
    }
    let want = 1;
    if VD_VBATCH == 1 {
        want = CWV_VBMAX;
    }
    let n = 0;
    let k = 0;
    while vq_tail != vq_head && n < want && k < 8 fuel 8 {
        let e = vq_tail % VD_VQ;
        vq_tail = wadd(vq_tail, 1);
        k = k + 1;
        if vq_need(e) == 1 {
            vq_be[n] = e;
            n = n + 1;
        }
    }
    if n >= 2 {
        cwv_vb_reset();
        let ok = 1;
        let i = 0;
        while i < n && ok == 1 fuel 4 {
            let e = vq_be[i];
            if cw_decode_vote(bufaddr(vq_buf) + VD_VREC * e, vq_len[e]) == 0 || cwv_vb_add(vd_spk_get(cw_signer)) != 1 {
                ok = 0;
            }
            i = i + 1;
        }
        if ok == 1 && cwv_vb_check() == 1 {
            vd_bls_ok = wadd(vd_bls_ok, n);
            vd_bls_bat = wadd(vd_bls_bat, 1);
            vd_bls_batn = wadd(vd_bls_batn, n);
            return 1;
        }
    }
    let i = 0;
    while i < n fuel 4 {
        vq_one(vq_be[i]);
        i = i + 1;
    }
    return 1;
}

// 1 when queued vote e still needs its BLS check (decoded, this epoch's,
// neither proven by its certificate nor moot).
fn vq_need(e: u64) -> u64 {
    if cw_decode_vote(bufaddr(vq_buf) + VD_VREC * e, vq_len[e]) == 0 {
        return 0;
    }
    if cw_epoch != vd_epoch || cw_signer >= vd_n {
        return 0;
    }
    // proven by the certificate its partials built (consensus/certs.tl)
    if cct_proven() == 1 {
        vd_bls_ok = wadd(vd_bls_ok, 1);
        vd_bls_cert = wadd(vd_bls_cert, 1);
        return 0;
    }
    // its certificate is already out: nothing left for its partials
    if cct_moot() == 1 {
        vd_bls_late = wadd(vd_bls_late, 1);
        return 0;
    }
    return 1;
}

// The one-by-one check of queued vote e (vq_need said it needs one).
fn vq_one(e: u64) -> u64 {
    if cw_decode_vote(bufaddr(vq_buf) + VD_VREC * e, vq_len[e]) == 0 {
        return 0;
    }
    if cwv_vote(vd_spk_get(cw_signer)) == 1 {
        vd_bls_ok = wadd(vd_bls_ok, 1);
    } else {
        vd_bls_bad = wadd(vd_bls_bad, 1);
        vd_faulty[vq_from[e]] = 1;
        cct_drop(cw_signer);
    }
    return 1;
}

var vd_vbuf: [u8; 256];

// Member i's share public key (G2) of this epoch's polynomial, computed once.
var vd_spk_ok: [u64; 16];
@span(return, 96) fn vd_spk_get(i: u64) -> u64 {
    if i >= 16 {
        // never: signers index the 16-member table
        rt_fatal(70);
        return mem_sl(bufaddr(vd_spk), 1536, 0, 96);
    }
    let p = mem_sl(bufaddr(vd_spk), 1536, 96 * i, 96);
    if vd_spk_ok[i] == 0 {
        cws_share_pk(i, p);
        vd_spk_ok[i] = 1;
    }
    return p;
}

// Seeds from votes: every vote carries its signer's partial signature of
// the round (the seed); t of them recover the view's seed signature
// (threshold_recover_bytes, Lagrange at 0), which elects the next view's
// leader as soon as the votes arrive, without waiting for a certificate.
// Recovered from partials that are BLS-checked only later, so the
// recovered seed is checked against the identity before the voter sees it
// (a bad partial then costs only the shortcut: the certificate's seed
// elects). Skipped once the next view's leader is known.
const PS_W = 64;
@slots(fe, 1) const VD_SEED = 8175;
var ps_view: [u64; PS_W];
var ps_mask: [u64; PS_W];
var ps_n: [u64; PS_W];
var ps_done: [u64; PS_W];
var ps_emask: [u64; PS_W];      // of ps_mask: the signers whose partial came early (vd_es_in)
var ps_buf: [u8; 49152];
var ps_out: [u8; 48];
var vd_seeds: u64;
var vd_seed_bad: u64;

@span(seed, 48) fn ps_add(now: u64, view: u64, signer: u64, seed: u64) -> u64 {
    return ps_add_e(now, view, signer, seed, 0);
}

// ps_add; early 1 for a peer's early partial (vd_es_in), which no vote
// proves later: if the seed it helps recover fails its check, ps_es_fail
// finds the bad early ones.
@span(seed, 48) fn ps_add_e(now: u64, view: u64, signer: u64, seed: u64, early: u64) -> u64 {
    if signer >= 16 || cws_t == 0 {
        return 0;
    }
    // the view comes off the wire unchecked: only views near ours may take
    // a slot (one far view per slot would wipe the partials gathered there)
    let cur = sx_view[0];
    if (view > cur && view - cur >= PS_W) || (view < cur && cur - view >= PS_W) {
        return 0;
    }
    let e = view % PS_W;
    if ps_view[e] != view {
        ps_view[e] = view;
        ps_mask[e] = 0;
        ps_n[e] = 0;
        ps_done[e] = 0;
        ps_emask[e] = 0;
    }
    if ps_done[e] == 1 || ((ps_mask[e] >> signer) & 1) == 1 {
        return 0;
    }
    sx_copy(mem_sl(bufaddr(ps_buf), 49152, (e * 16 + signer) * 48, 48), seed, 48);
    ps_mask[e] = ps_mask[e] | (1 << signer);
    if early == 1 {
        ps_emask[e] = ps_emask[e] | (1 << signer);
    }
    ps_n[e] = wadd(ps_n[e], 1);
    if ps_n[e] < cws_t {
        return 0;
    }
    ps_done[e] = 1;
    let s1 = sxv_slot(wadd(view, 1));
    if s1 != SX_W * SX_NI && sv_leader[s1] != 0 {
        return 0;
    }
    let k = 0;
    let i = 0;
    while i < 16 && k < cws_t fuel 16 {
        if ((ps_mask[e] >> i) & 1) == 1 {
            cwv_load(TH_CSIG + k, mem_sl(bufaddr(ps_buf), 49152, (e * 16 + i) * 48, 48), 48);
            th_idx[k] = i;
            k = k + 1;
        }
        i = i + 1;
    }
    if threshold_recover_bytes(VD_SEED, k) != 1 {
        ps_es_fail(e, view);
        return 0;
    }
    let q = pq_head % PQ_N;
    cws_raw_bytes(VD_SEED, mem_sl(bufaddr(pq_buf), 768, 48 * q, 48), 48);
    // one bad partial gives a wrong seed, and the voter keeps the first
    // seed of a view: check it (one pairing) before it elects a leader, or
    // a member could pick our leaders (a certificate's seed then decides)
    if cwv_seed(vd_id(), vd_epoch, view, bufaddr(pq_buf) + 48 * q) != 1 {
        vd_seed_bad = wadd(vd_seed_bad, 1);
        ps_es_fail(e, view);
        return 0;
    }
    pq_view[q] = view;
    pq_head = wadd(pq_head, 1);
    vd_seeds = wadd(vd_seeds, 1);
    return 1;
}

// A seed recovered with slot e's partials failed (a bad point or a wrong
// seed). Partials from votes are proven by their votes' BLS checks later,
// but early ones (vd_es_in) never are: each early partial in the slot is
// checked alone against its signer's share key (one pairing each, only
// here, so only when one was bad); a bad one's signer sends no more early
// partials we take this epoch (vd_es_ban), its bit is cleared and the slot
// reopens, so the honest partials still to come (early or on votes) can
// recover the seed. With no bad early partial the slot stays done, as
// before early seeds: the certificate's seed elects.
var vd_es_ban: [u64; 16];       // signer i: epoch + 1 when its early partials are ignored
var vd_es_bad: u64;             // early partials found bad
fn ps_es_fail(e: u64, view: u64) -> u64 {
    if e >= PS_W || ps_emask[e] == 0 {
        return 0;
    }
    let cut = 0;
    let i = 0;
    while i < 16 fuel 16 {
        if ((ps_emask[e] >> i) & 1) == 1 {
            let sd = mem_sl(bufaddr(ps_buf), 49152, (e * 16 + i) * 48, 48);
            if cwv_seed(vd_spk_get(i), vd_epoch, view, sd) != 1 {
                vd_es_ban[i] = wadd(vd_epoch, 1);
                vd_es_bad = wadd(vd_es_bad, 1);
                ps_mask[e] = ps_mask[e] ^ (1 << i);
                ps_n[e] = wsub(ps_n[e], 1);
                cut = 1;
            }
        }
        i = i + 1;
    }
    ps_emask[e] = 0;
    if cut != 0 {
        ps_done[e] = 0;
    }
    return cut;
}

// Early seeds (TL_ES=0 turns them off; tempolang peers, channel 6): as it enters a view a
// validator sends the peers its partial seed signature of that view (tag
// VD_ES_TAG, version 1, epoch and view u64 LE, the 48 bytes), the same
// partial its first vote of the view carries (the seed signs the round
// alone, not a proposal), so the view's seed, and with it the next view's
// leader, is recovered (ps_add, checked by one pairing) before the view's
// block arrives: only that leader then forks an early build child on the
// block (node/val_glue.tl vg_ex_try) and gets the block's write set. A
// missing or bad partial costs only the shortcut: the votes' partials and
// the certificate's seed elect as before.
const VD_ES_TAG = 0xf8;
const VD_ES_LEN = 66;
var vd_es_v: u64;               // the view (+ 1) whose partial went out
var vd_es_e: u64;               // its epoch
var vd_es_buf: [u8; 66];
var vd_es_rm: [u8; 64];
var vd_es_out: u64;             // early partials sent
var vd_es_got: u64;             // received from peers
var vd_es_on: u64;              // 1 on: the node sets it at start (TL_ES, default 1: node/val_glue.tl vg_tr_init); 2..5 are tests/node/tlnet/es_fault.sh's faults
var vd_es_k: [u8; 8] = "TL_ES=";

fn vd_es_send() -> u64 {
    let v = sx_view[0];
    if v >= SX_VLIM || (vd_es_v == v + 1 && vd_es_e == vd_epoch) || vd_es_on == 0 {
        return 0;
    }
    vd_es_v = v + 1;
    vd_es_e = vd_epoch;
    // the faults of tests/node/tlnet/es_fault.sh: 2 the partial of another
    // round (a valid point, a wrong partial), 3 bytes that are no point,
    // 4 a wrong epoch, 5 each sent twice and a far view's too
    let sv = v;
    if vd_es_on == 2 {
        sv = wadd(v, 1000);
    }
    let rm = bufaddr(vd_es_rm);
    let rl = cw_encode_round(rm, 64, 0, vd_epoch, sv);
    if rl > 64 {
        return 0;
    }
    let b = bufaddr(vd_es_buf);
    if cws_sign(3, rm, rl, mem_sl(b, VD_ES_LEN, 18, 48)) == 0 {
        return 0;
    }
    store8(b, VD_ES_TAG);
    store8(b + 1, 1);
    store64(b + 2, vd_epoch);
    store64(b + 10, v);
    if vd_es_on == 1 || vd_es_on == 5 {
        ps_add(sx_now[0], v, vd_me, mem_sl(b, VD_ES_LEN, 18, 48));
    }
    if vd_es_on == 3 {
        store8(b + 18, load8(b + 18) ^ 0x1f);
    }
    if vd_es_on == 4 {
        store64(b + 2, wadd(vd_epoch, 1));
    }
    vd_es_out = wadd(vd_es_out, 1);
    // only to tempolang peers (node_es_peers: bit i for peer i of
    // net/peers.tl, the node's "G" lines): tempo registers no channel 6
    // and drops a connection that sends on it
    let tl = node_es_peers();
    if tl == 0 {
        return 0;
    }
    let skip = U64_ALL ^ tl;
    let c = np_bcast_skip(6, 0, b, VD_ES_LEN, skip);
    if vd_es_on == 5 {
        c = wadd(c, np_bcast_skip(6, 0, b, VD_ES_LEN, skip));
        store64(b + 10, wadd(v, 3 * PS_W));
        c = wadd(c, np_bcast_skip(6, 0, b, VD_ES_LEN, skip));
    }
    return c;
}

// A peer's early partial (m, mn: one channel 6 message with VD_ES_TAG).
@span(m, mn) fn vd_es_in(now: u64, m: u64, mn: u64) -> u64 {
    if mn != VD_ES_LEN || np_from >= 16 || vd_faulty[np_from] == 1 || load64(m + 2) != vd_epoch {
        return 0;
    }
    let sg = vd_pmap[np_from];
    if sg >= vd_n || sg >= 16 || vd_es_ban[sg] == wadd(vd_epoch, 1) {
        return 0;
    }
    vd_es_got = wadd(vd_es_got, 1);
    return ps_add_e(now, load64(m + 10), sg, mem_sl(m, mn, 18, 48), 1);
}

// Recovered seeds wait here until the outbound queue was sent: sx_on_seed
// begins a new voter step, which clears the voter's outbound queue, so it
// must never run inside a handler or vd_flush.
const PQ_N = 16;
var pq_view: [u64; PQ_N];
var pq_buf: [u8; 768];
var pq_head: u64;
var pq_tail: u64;

fn vd_seed_drain(now: u64) -> u64 {
    let it = 0;
    while pq_tail < pq_head && it < PQ_N fuel PQ_N {
        it = it + 1;
        let q = pq_tail % PQ_N;
        pq_tail = pq_tail + 1;
        sx_on_seed(now, pq_view[q], mem_sl(bufaddr(pq_buf), 768, 48 * q, 48));
        vd_flush();
    }
    return 0;
}

// TL_TRACE (the node sets vd_tr; 0: off): "TB <event> <view> <unix us> <a>"
// lines, the per-view stage times scripts/mixnet/trace.sh reads. Here the
// votes we send: n (notarize, after our verify), u (nullify), k (finalize,
// once we hold the view's notarization); val_glue adds the rest.
var vd_tr: u64;
var vd_trts: [u8; 16];
// The driver's world seam (tl0c/det.tl): its clock read.
world sx_validator_os { clock: vd_clock; }
@total @span(ts, 16) fn vd_clock(ts: u64) -> u64 {
    return syscall6(228, 0, ts, 0, 0, 0, 0);
}
fn vd_tr_ev(ev: u64, view: u64, a: u64) -> u64 {
    vd_clock(bufaddr(vd_trts));
    put('T');
    put('B');
    put(' ');
    put(ev);
    put(' ');
    put_num(view);
    put(' ');
    put_num(wadd(wmul(load64(bufaddr(vd_trts)), 1000000), load64(bufaddr(vd_trts) + 8) / 1000));
    put(' ');
    put_num(a);
    put(10);
    return 0;
}

// Sign and send the voter's outbound queue.
fn vd_flush() -> u64 {
    let o = 0;
    while o < sx_ob_n fuel SX_OBMAX {
        let kind = VoteKind(sx_ob_kind[o]);
        let k = cws_vote(bufaddr(vd_vbuf), kind, vd_epoch, sx_ob_view[o], sx_ob_parent[o], mem_sl(sx_ob_dig_m(), SX_OBN, 32 * o, 32), vd_me);
        if k != 0 && k <= 256 {
            np_bcast(0, vd_epoch, bufaddr(vd_vbuf), k);
            ps_add(sx_now[0], sx_ob_view[o], vd_me, mem_sl(cws_m(), 256, 176, 48));
            cct_vote(bufaddr(vd_vbuf), k);
            vd_sent[kind] = wadd(vd_sent[kind], 1);
            put('V');
            put(' ');
            put_num(kind);
            put(' ');
            put_num(sx_ob_view[o]);
            if sx_ob_re[o] == 1 {
                put(' ');
                put('r');
            }
            put(10);
            if vd_tr != 0 {
                let ev = 'n';
                if kind == VoteKind.Nullify {
                    ev = 'u';
                } else if kind == VoteKind.Finalize {
                    ev = 'k';
                }
                vd_tr_ev(ev, sx_ob_view[o], 0);
            }
        }
        o = o + 1;
    }
    sx_ob_n = 0;
    vd_es_send();
    flush();
    return 0;
}

var vd_t48: [u8; 48];

@span(m, mn) fn vd_on_vote(now: u64, m: u64, mn: u64) -> u64 {
    if cw_decode_vote(m, mn) == 0 {
        return 0;
    }
    if cw_epoch != vd_epoch {
        vd_eother = wadd(vd_eother, 1);
        return 0;
    }
    if cw_signer != vd_pmap[np_from] || vd_faulty[np_from] == 1 {
        return 0;
    }
    vd_vin = wadd(vd_vin, 1);
    vq_push(np_from, m, mn);
    if vd_tr != 0 && cw_kind == VoteKind.Notarize && cw_signer == sx_leader(cw_view) {
        vd_tr_ev('L', cw_view, cw_parent);   // the leader's proposal arrived
    }
    if vd_verbose == 1 && cw_kind == VoteKind.Notarize {
        put('N');
        put(' ');
        put_num(cw_view);
        put(' ');
        put_num(cw_signer);
        put(' ');
        put_num(sx_leader(cw_view));
        put(10);
    }
    let v = cw_view;
    let sg = cw_signer;
    let kind = cw_kind;
    let pv = cw_parent;
    let seed = bufaddr(vd_t48);
    sx_copy(seed, cw_ssig_s(), 48);
    sx_on_vote(now, cw_kind, cw_signer, cw_epoch, cw_view, cw_parent, cw_payload_s());
    ps_add(now, v, sg, seed);
    cct_vote(m, mn);
    // a proposal on a parent view we hold no notarization for (only its
    // nullification, or nothing): fetch the parent's notarization
    if kind == VoteKind.Notarize && pv > sx_finv[0] && pv < v {
        if sx_have_notar(pv) == 0 {
            rv_want_notar(vd_epoch, pv, wadd(now, VD_FETCH_CERT));
        }
    }
    // and the nullifications of the views between that it lacks (Simplex's
    // resolver, channel 2), the view's leader asked first
    if kind == VoteKind.Notarize && pv < v && wsub(v, pv) > 1 {
        vd_sr_need(now, v, pv, sx_leader(v), sg);
    }
    return 0;
}

// --- Simplex's resolver (net/sxres.tl, channel 2) ------------------------------
//
// Proposals whose ancestry lacks nullifications here: (view, parent view,
// peer to ask first), the last VD_SP seen. Each view between with no
// nullification known to the voter is fed from the certificates held (a
// nullification fetched or received earlier that the voter could not
// join to a run yet: outside its window) or fetched, lowest view first,
// again after every certificate the resolver brings.
const VD_SP = 4;
const VD_SPAN = 256;
var vd_sp_v: [u64; VD_SP];
var vd_sp_pv: [u64; VD_SP];
var vd_sp_ld: [u64; VD_SP];
var vd_sp_next: u64;
var vd_sr_fed: u64;
var vd_sr_want: u64;
var vd_sr_ok: u64;
var vd_ch2: u64;
var vd_srbuf: [u8; 256];

// The peer index of participant p (U64_ALL none).
@total fn vd_peer_of(p: u64) -> u64 {
    let i = 0;
    while i < vd_npeer fuel 16 {
        if vd_pmap[i] == p {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}

fn vd_sr_apply(now: u64, e: u64) -> u64 {
    let v = vd_sp_v[e];
    if v == 0 {
        return 0;
    }
    if v < sx_view[0] || v <= sx_finv[0] {
        vd_sp_v[e] = 0;
        return 0;
    }
    let w = vd_sp_pv[e] + 1;
    if w <= sx_finv[0] {
        w = sx_finv[0] + 1;
    }
    let n = 0;
    while w < v && n < VD_SPAN fuel VD_SPAN {
        if sx_nullified(w) == 0 {
            let c = sq_held(vd_epoch, w);
            if c != 0 {
                let cl = sq_hlen;
                if cl <= 256 {
                    let b = mem_sl(bufaddr(vd_srbuf), 256, 0, cl);
                    sx_copy(b, mem_sl(sq_xb(), SQ_ZB, wsub(c, sq_xb()), cl), cl);
                    if cw_decode_cert(b, cl) == 1 {
                        vd_sr_fed = wadd(vd_sr_fed, 1);
                        sx_on_cert(now, VoteKind.Nullify, vd_epoch, w, 0, cw_payload_s(), b, cl);
                    }
                }
            } else if sq_want(vd_epoch, w, vd_sp_ld[e], now) == 1 {
                vd_sr_want = wadd(vd_sr_want, 1);
            }
        }
        w = w + 1;
        n = n + 1;
    }
    return 0;
}

fn vd_sr_apply_all(now: u64) -> u64 {
    let e = 0;
    while e < VD_SP fuel VD_SP {
        vd_sr_apply(now, e);
        e = e + 1;
    }
    return 0;
}

// A proposal at view v on parent view pv (leader: its participant index,
// else the signer's).
fn vd_sr_need(now: u64, v: u64, pv: u64, leader: u64, signer: u64) -> u64 {
    if pv >= v || v - pv < 2 || v < sx_view[0] || v >= sx_view[0] + SX_W {
        return 0;
    }
    let e = 0;
    while e < VD_SP fuel VD_SP {
        if vd_sp_v[e] == v && vd_sp_pv[e] == pv {
            return 0;
        }
        e = e + 1;
    }
    e = vd_sp_next % VD_SP;
    vd_sp_next = wadd(vd_sp_next, 1);
    let ld = vd_peer_of(leader);
    if ld == U64_ALL {
        ld = vd_peer_of(signer);
    }
    vd_sp_v[e] = v;
    vd_sp_pv[e] = pv;
    vd_sp_ld[e] = ld;
    vd_sr_apply(now, e);
    return 0;
}

// A certificate the resolver brought for a request (sq_on_resp 3): checked
// as validate() does (sq_check, then BLS against the identity), kept to
// serve, then given to the voter as a channel-1 certificate is.
// The payload digest in b (cl bytes), the copy of the certificate at c
// that sq_check just decoded: the zero digest for a nullification.
@span(b, cl, return, 32) fn vd_srpl(b: u64, cl: u64, c: u64, kind: VoteKind) -> u64 {
    if kind != VoteKind.Nullify {
        return mem_sl(b, cl, wsub(cw_payload, c), 32);
    }
    return mem_sl(bufaddr(vd_srbuf), 256, 0, 32);
}

@span(c, cl) fn vd_on_srcert(now: u64, c: u64, cl: u64) -> u64 {
    let ok = 0;
    if cl <= 256 && sq_check(c, cl, sq_cep, sq_cview) == 1 && cwv_cert(vd_id()) == 1 {
        ok = 1;
    }
    sq_result(now, ok);
    if ok == 0 {
        vd_cert_bad = wadd(vd_cert_bad, 1);
        return 0;
    }
    vd_sr_ok = wadd(vd_sr_ok, 1);
    if cl > 256 {
        return 0;
    }
    let b = mem_sl(bufaddr(vd_srbuf), 256, 0, cl);
    sx_copy(b, c, cl);
    let kind = cw_kind;
    let v = cw_view;
    let par = cw_parent;
    // the payload digest, in the copy
    let pl = vd_srpl(b, cl, c, kind);
    sq_cert(b, cl);
    let cok = cwv_known(b, cl);
    if cok == 1 {
        rv_cert(cok, b, cl);
    }
    if kind != VoteKind.Nullify && sxv_slot(v) != SX_W * SX_NI && sb_find(pl) == U64_ALL {
        rv_want(pl, wadd(now, VD_FETCH_CERT));
    }
    let pas = sx_passive[0];
    if v >= wadd(sx_view[0], SX_W) {
        sx_passive[0] = 1;
    }
    sx_on_cert(now, kind, vd_epoch, v, par, pl, b, cl);
    sx_passive[0] = pas;
    vd_sr_apply_all(now);
    return 0;
}

// Requests due on channel 2, each to one connected member.
fn vd_sr_tick(now: u64) -> u64 {
    let up = 0;
    let i = 0;
    while i < np_n fuel NP_MAX {
        if np_fd[i] != U64_ALL {
            up = up | (1 << i);
        }
        i = i + 1;
    }
    let k = sq_tick(now, sx_finv[0], up, np_me, np_n);
    let it = 0;
    while k > 0 && it < 16 fuel 16 {
        it = it + 1;
        np_send(sq_to, 2, vd_epoch, sq_txb(), k);
        k = sq_tick(now, sx_finv[0], up, np_me, np_n);
    }
    return 0;
}

// A notarization fetched for a proposal's parent (rv_want_notar, rv_on_msg
// 3): BLS-checked as a channel-1 certificate, kept (rv_cert), its block fed
// as a broadcast one, then given to the voter.
var vd_nbuf: [u8; 512];
var vd_nfetch: u64;
// rv_on_msg's notarized block (m[rv_off..rv_off+rv_len): the certificate's
// rv_ncl bytes, then the block): the certificate, then the block.
@span(m, mn) fn vd_on_notar(now: u64, m: u64, mn: u64) -> u64 {
    let ncl = rv_ncl;
    let rl = rv_len;
    if ncl >= 512 || ncl > rl {
        return 0;
    }
    let r = mem_sl(m, mn, rv_off, rl);
    let cl = ncl + 1;
    let c = mem_sl(bufaddr(vd_nbuf), 512, 0, cl);
    store8(c, VoteKind.Notarize);
    sx_copy(mem_sl(c, cl, 1, ncl), mem_sl(r, rl, 0, ncl), ncl);
    let bl = rl - ncl;
    let b = mem_sl(r, rl, ncl, bl);
    if cw_decode_cert(c, cl) == 0 || cw_kind != VoteKind.Notarize || cw_epoch != vd_epoch || cwv_cert(vd_id()) != 1 {
        vd_cert_bad = wadd(vd_cert_bad, 1);
        return 0;
    }
    let v = cw_view;
    let par = cw_parent;
    let pl = mem_sl(c, cl, wsub(cw_payload, c), 32);
    vd_nfetch = wadd(vd_nfetch, 1);
    let cok = cwv_known(c, cl);
    if cok == 1 {
        rv_cert(cok, c, cl);
    }
    sq_cert(c, cl);
    vd_on_block(now, b, bl);
    sx_on_cert(now, VoteKind.Notarize, vd_epoch, v, par, pl, c, cl);
    vd_sr_apply_all(now);
    return 0;
}

// A backfilled height (rv_on_msg 4): its finalization BLS-checked against
// the identity (a reshare keeps it, so any epoch's), then stored.
var vd_bfok: u64;
@span(m, mn) fn vd_on_bf(now: u64, m: u64, mn: u64) -> u64 {
    let ncl = rv_ncl;
    if ncl >= 512 {
        rv_bf_reject(now);
        return 0;
    }
    let cl = ncl + 1;
    let c = mem_sl(bufaddr(vd_nbuf), 512, 0, cl);
    store8(c, VoteKind.Finalize);
    sx_copy(mem_sl(c, cl, 1, ncl), mem_sl(m, mn, rv_off, ncl), ncl);
    if cw_decode_cert(c, cl) == 0 || cw_kind != VoteKind.Finalize || cwv_cert(vd_id()) != 1 {
        vd_cert_bad = wadd(vd_cert_bad, 1);
        rv_bf_reject(now);
        return 0;
    }
    vd_bfok = wadd(vd_bfok, 1);
    rv_bf_store(m);
    return 0;
}

// Catch-up (rv_sy_*): while the node is behind (node_sync: the next height
// it applies, 0 when not), Finalized{h} answers are taken in height order,
// a run of up to VD_SY_BATCH held heights that link up by hash from the
// tip at a time. The run's top finalization alone is BLS-checked: it
// finalizes the blocks below it, which its block commits to by hash
// (docs/ARCHITECTURE.md, catch-up). Their own finalizations (each naming
// its block) are kept unchecked (rv_sy_done_anc) and checked later as one
// batch (vd_dv_tick) before the store serves them. When the top one fails,
// the whole run's are checked as one batch (cwv_batch_*; one by one when
// the batch fails, up to the first bad one). Then each block is fed as a
// fetched one and committed (node_sync_commit, 1 when it became the tip,
// or the tip is already past its height).
const VD_SY_BATCH = 32;
var vd_sytip: [u8; 32];
var vd_sybuf: [u8; 8192];
@range(256) var vd_sylen: [u64; VD_SY_BATCH];
var vd_sync_ok: u64;
var vd_sync_batches: u64;
var vd_sync_top: u64;
var vd_dv_ok: u64;
var vd_dv_bad: u64;
var vd_dv_last: u64;
// Sync batch entry i: its certificate slot (256 bytes) and length.
@span(return, 256) @pre(i < VD_SY_BATCH) fn vd_syc(i: u64) -> u64 {
    return mem_sl(bufaddr(vd_sybuf), 8192, 256 * i, 256);
}
// The n bytes at p, which rv_sy_pick_at points into the resolver's sync
// buffer, as a span (halts unless they lie in it).
@span(return, n) fn vd_syin(p: u64, n: u64) -> u64 {
    return mem_sl(rv_sy_bufg(), RV_SY_BUFN, wsub(p, rv_sy_bufg()), n);
}
// The picked entry's digest (rv_sy_d, in the resolver's sync digests).
@span(return, 32) fn vd_sydig() -> u64 {
    return mem_sl(rv_sy_digg(), RV_SY_DIGN, wsub(rv_sy_d, rv_sy_digg()), 32);
}

@run(report) fn vd_sync(now: u64) -> u64 {
    if vd_sy_later != 0 && vd_sy_later <= vd_epoch {
        vd_sy_later = 0;
        node_sync_later(vd_epoch, 0, now);
    }
    rv_sy_set(vd_node_sync(bufaddr(vd_sytip), now), bufaddr(vd_sytip));
    rv_sy_tick(now);
    let k = rv_sy_run(now, VD_SY_BATCH);
    if k == 0 {
        // checks deferred finalizations while nothing is ready: a full
        // batch while catching up, a few at a time while voting
        if rv_sy_on == 1 {
            vd_dv_tick(VD_SY_BATCH);
        } else if now >= wadd(vd_dv_last, 200) {
            vd_dv_last = now;
            vd_dv_tick(4);
        }
        return 0;
    }
    let h0 = rv_sy_base;
    // gap blocks (rv_sy_gap: heights no member has a finalization for,
    // fetched by digest from the block above) have none: the run ends at
    // its last finalization, whose check vouches for every block below it
    let run = rv_sy_cut(k);
    if run == 0 {
        return 0;
    }
    k = rv_sy_len(run);
    if k > VD_SY_BATCH {
        // never: rv_sy_run returns at most the batch it was given
        px_exit(70);
        return 0;
    }
    let gap = rv_sy_rgap;
    // the finalizations, tagged; each names its block (bad: the first
    // that does not decode or name it; the top, cut after the last
    // finalization, holds one)
    let good = 1;
    let bad = rv_sy_fin(mem_sub(k, 1));
    let i = 0;
    let ix = 0;
    while ix < k && ix < VD_SY_BATCH fuel VD_SY_BATCH {
        i = ix;
        ix = ix + 1;
        rv_sy_pick_at(i);
        let scl = rv_sy_cl;
        if scl == 0 {
            vd_sylen[i] = 0;
            i = ix;
            continue;
        }
        if scl >= 256 {
            k = i;
            break;
        }
        vd_sylen[i] = scl + 1;
        store8(vd_syc(i), VoteKind.Finalize);
        sx_copy(mem_sl(vd_syc(i), 256, 1, scl), vd_syin(rv_sy_c, scl), scl);
        if cw_decode_cert(vd_syc(i), scl + 1) == 0 || cw_kind != VoteKind.Finalize || ns_eq(cw_payload_s(), vd_sydig(), 32) == 0 {
            if good == 1 {
                bad = rv_sy_fin(i);
            }
            good = 0;
        }
        i = i + 1;
    }
    if k == 0 {
        // the base's finalization is too long to be one
        let f0 = rv_sy_fin(0);
        if f0 == 0 {
            px_exit(70);
            return 0;
        }
        rv_sy_refuse(run, f0, now);
        return 0;
    }
    vd_sync_batches = wadd(vd_sync_batches, 1);
    let ok = 0;
    let top = 0;
    if good == 1 {
        rv_sy_pick_at(k - 1);
        if cw_decode_cert(vd_syc(k - 1), vd_sylen[k - 1]) == 1 && cwv_cert(vd_id()) == 1 {
            ok = k;
            top = 1;
            vd_sync_top = wadd(vd_sync_top, 1);
        }
    }
    // with a gap block below, only the top finalization vouches for the
    // run: the height whose finalization failed is asked again (failing
    // the base, a gap block, would keep the bad one held)
    if ok == 0 && gap == 1 {
        vd_cert_bad = wadd(vd_cert_bad, 1);
        if bad == 0 {
            px_exit(70);
            return 0;
        }
        rv_sy_refuse(run, bad, now);
        return 0;
    }
    if ok == 0 {
        cwv_batch_reset();
        i = 0;
        while i < k && good == 1 fuel VD_SY_BATCH {
            rv_sy_pick_at(i);
            cw_decode_cert(vd_syc(i), vd_sylen[i]);
            if cwv_batch_add() != 1 {
                good = 0;
            }
            i = i + 1;
        }
        if good == 1 && cwv_batch_check(vd_id()) == 1 {
            ok = k;
        } else {
            // one by one, up to the first bad one
            while ok < k fuel VD_SY_BATCH {
                rv_sy_pick_at(ok);
                if cw_decode_cert(vd_syc(ok), vd_sylen[ok]) == 0 || cw_kind != VoteKind.Finalize || ns_eq(cw_payload_s(), vd_sydig(), 32) == 0 || cwv_cert(vd_id()) != 1 {
                    break;
                }
                ok = ok + 1;
            }
            if ok == 0 {
                vd_cert_bad = wadd(vd_cert_bad, 1);
                let f0 = rv_sy_fin(0);
                if f0 == 0 {
                    px_exit(70);
                    return 0;
                }
                rv_sy_refuse(run, f0, now);
                return 0;
            }
        }
    }
    let rok = rv_sy_accept(run, ok);
    if rok == 0 {
        return 0;
    }
    i = 0;
    while i < ok fuel VD_SY_BATCH {
        if rv_sy_base != wadd(h0, i) {
            return i;
        }
        rv_sy_pick_at(0);
        let ep = 0;
        let v = 0;
        let cl = vd_sylen[i];
        if cl != 0 {
            cw_decode_cert(vd_syc(i), cl);
            ep = cw_epoch;
            v = cw_view;
        }
        let bl = rv_sy_bl;
        vd_on_block(now, vd_syin(rv_sy_b, bl), bl);
        // below a checked top: committed without its certificate, which
        // is checked later
        if top == 1 && i + 1 < ok {
            cl = 0;
        }
        if vd_node_commit(vd_sydig(), rv_sy_base, ep, v, vd_syc(i), cl) == 0 {
            rv_sy_unapplied(rok, now);
            return i;
        }
        if cl == 0 {
            rv_sy_apply(rok, 1, now);
        } else {
            rv_sy_apply(rok, 0, now);
        }
        vd_sync_ok = wadd(vd_sync_ok, 1);
        i = i + 1;
    }
    return ok;
}

// Up to max deferred finalizations (rv_dv_*), oldest first, BLS-checked
// as one batch (one by one when it fails) and stored with their blocks;
// a bad one is dropped (the store keeps its block as an ancestor).
// The digest of the block rv_dv_at last found (call only when it found one):
// the block store's entry for rv_dv_hh, looked up again as a span.
@span(return, 32) fn vd_dvd() -> u64 {
    return bs_ed(bs_by_height(rv_dv_hh));
}

fn vd_dv_tick(max: u64) -> u64 {
    let n = rv_dv_count();
    if n == 0 {
        return 0;
    }
    if n > max {
        n = max;
    }
    if n > VD_SY_BATCH {
        n = VD_SY_BATCH;
    }
    cwv_batch_reset();
    let good = 1;
    let i = 0;
    while i < n && i < VD_SY_BATCH fuel VD_SY_BATCH {
        let d = rv_dv_at(i);
        vd_sylen[i] = 0;
        let dcl = rv_dv_ccl;
        if d != 0 && dcl < 256 {
            store8(vd_syc(i), VoteKind.Finalize);
            sx_copy(mem_sl(vd_syc(i), 256, 1, dcl), mem_sl(rv_dv_bufg(), RV_DV_BUFN, wsub(rv_dv_c, rv_dv_bufg()), dcl), dcl);
            vd_sylen[i] = dcl + 1;
        }
        if vd_sylen[i] == 0 {
            good = 0;
        } else if cw_decode_cert(vd_syc(i), vd_sylen[i]) == 0 || cw_kind != VoteKind.Finalize || ns_eq(cw_payload_s(), vd_dvd(), 32) == 0 || cwv_batch_add() != 1 {
            good = 0;
        }
        i = i + 1;
    }
    let all = 0;
    if good == 1 && cwv_batch_check(vd_id()) == 1 {
        all = 1;
    }
    i = 0;
    while i < n fuel VD_SY_BATCH {
        let ok = all;
        if all == 0 {
            let d = rv_dv_at(i);
            if d != 0 && vd_sylen[i] != 0 {
                if cw_decode_cert(vd_syc(i), vd_sylen[i]) == 1 && cw_kind == VoteKind.Finalize && ns_eq(cw_payload_s(), vd_dvd(), 32) == 1 && cwv_cert(vd_id()) == 1 {
                    ok = 1;
                }
            }
        }
        if ok == 1 && rv_dv_store(i) == 1 {
            vd_dv_ok = wadd(vd_dv_ok, 1);
        } else if ok == 0 {
            vd_dv_bad = wadd(vd_dv_bad, 1);
        }
        i = i + 1;
    }
    rv_dv_pop(n);
    return n;
}

@span(m, mn) fn vd_on_cert(now: u64, m: u64, mn: u64) -> u64 {
    if vd_faulty[np_from] == 1 {
        return 0;
    }
    if cw_decode_cert(m, mn) == 0 {
        vd_cert_bad = wadd(vd_cert_bad, 1);
        return 0;
    }
    if cw_epoch != vd_epoch {
        vd_eother = wadd(vd_eother, 1);
        vd_cert_later(now);
        return 0;
    }
    let s = sxv_slot(cw_view);
    // a certificate whose seed already set the next view's leader adds
    // nothing once its kind is known for the view
    let s1 = sxv_slot(wadd(cw_view, 1));
    let seeded = 0;
    if s1 != SX_W * SX_NI && sv_leader[s1] != 0 {
        seeded = 1;
    }
    if s != SX_W * SX_NI && seeded == 1 {
        if cw_kind == VoteKind.Nullify && sv_cnull[s] != 0 {
            vd_cert_dup = wadd(vd_cert_dup, 1);
            return 0;
        }
        if cw_kind == VoteKind.Notarize && sv_cnotar[s] != 0 {
            vd_cert_dup = wadd(vd_cert_dup, 1);
            return 0;
        }
        if cw_kind == VoteKind.Finalize && sv_cfin[s] != 0 {
            vd_cert_dup = wadd(vd_cert_dup, 1);
            return 0;
        }
    } else if cw_view < sx_view[0] {
        vd_cert_dup = wadd(vd_cert_dup, 1);
        return 0;
    }
    if cwv_cert(vd_id()) != 1 {
        // an honest member forwards only verified certificates: block the
        // sender (commonware blocks it too), or each forged certificate
        // costs a pairing check and one member could keep the loop busy
        vd_cert_bad = wadd(vd_cert_bad, 1);
        vd_faulty[np_from] = 1;
        cct_drop(np_from);
        return 0;
    }
    vd_cert_ok = wadd(vd_cert_ok, 1);
    cct_got(cw_kind, cw_view, m, mn);
    let cok = cwv_known(m, mn);
    if cok == 1 {
        rv_cert(cok, m, mn);
    }
    sq_cert(m, mn);
    if cw_kind != VoteKind.Nullify && s != SX_W * SX_NI && sb_find(cw_payload_s()) == U64_ALL {
        rv_want(cw_payload_s(), wadd(now, VD_FETCH_CERT));
    }
    // far ahead (joining, or after a stall): skip there as an observer does
    let pas = sx_passive[0];
    if cw_view >= wadd(sx_view[0], SX_W) {
        sx_passive[0] = 1;
    }
    sx_on_cert(now, cw_kind, cw_epoch, cw_view, cw_parent, cw_payload_s(), m, mn);
    sx_passive[0] = pas;
    return 0;
}

// Certificates we assembled (consensus/certs.tl) or forward, on channel 1.
@span(buf, len) fn cert_send(buf: u64, len: u64) -> u64 {
    let skip = 0;
    if vd_drop1 != 0 && len > 0 && ((vd_drop1k >> (load8(buf) & 63)) & 1) == 1 {
        skip = vd_drop1;
        vd_drop1n = wadd(vd_drop1n, 1);
    }
    np_bcast_skip(1, vd_epoch, buf, len, skip);
    let cok = cwv_known(buf, len);
    if cok == 1 {
        rv_cert(cok, buf, len);
    }
    sq_cert(buf, len);
    return 0;
}

@run @span(b, n) fn vd_on_block(now: u64, b: u64, n: u64) -> u64 {
    let e = sb_next % VD_NB;
    sb_len[e] = 0;
    if sb_parse(e, b, n) == 0 {
        return 0;
    }
    rv_have(sb_digs(e));
    if np_pf_on == 1 {
        // TL_NETPROF: the block store's copy's minor faults (vd_pf_fst)
        let f0 = np_minflt();
        rv_store(sb_digs(e), b, n);
        vd_pf_fst = wadd(vd_pf_fst, wsub(np_minflt(), f0));
    } else {
        rv_store(sb_digs(e), b, n);
    }
    sb_next = wadd(sb_next, 1);
    vd_blocks = wadd(vd_blocks, 1);
    vd_block_epoch(e, now, b, n);
    if vd_verbose == 1 {
        put('B');
        put(' ');
        put_num(sb_view[e]);
        put(' ');
        put_num(np_from);
        put(10);
    }
    np_pf_mark();
    sx_on_block(now, sb_digs(e), b, n);
    // a proposed block names its parent view: the nullifications between
    if sb_ctx[e] == 1 && sb_epoch[e] == vd_epoch && sb_pview[e] < sb_view[e] && wsub(sb_view[e], sb_pview[e]) > 1 {
        vd_sr_need(now, sb_view[e], sb_pview[e], sx_leader(sb_view[e]), U64_ALL);
    }
    return 0;
}

// --- epochs -------------------------------------------------------------------

// Boundary candidates: blocks at the epoch's last height carrying the next
// epoch's outcome (more than one when views re-proposed the height).
const VD_NC = 4;
@range(VD_OCAP) var vd_cand_n: [u64; VD_NC];
var vd_cand_dig: [u8; 128];
var vd_cand: [u8; 131072];
var vd_cand_next: u64;
var vd_cand_auth: u64;
var vd_lastfd: [u8; 32];
// Boundaries of later epochs met on a walk back from a verified certificate
// of epoch vd_chase_ep (final: below that epoch's first height): entered
// one after another once the walk reached ours.
const VD_NA = 8;
var vd_auth_ep: [u64; VD_NA];
@range(VD_OCAP) var vd_auth_n: [u64; VD_NA];
var vd_auth_dig: [u8; 256];
var vd_auth: [u8; 262144];
var vd_chase_ep: u64;

// The 32-byte mappings vd_init makes (their only assignments).
const VD_CDN = 128;   // 32 * VD_NC
@span(return, VD_CDN) fn vd_cdigp() -> u64 {
    return bufaddr(vd_cand_dig);
}
@span(return, 32) fn vd_sharep() -> u64 {
    return bufaddr(vd_share);
}
@span(return, 32) fn vd_boundp() -> u64 {
    return bufaddr(vd_bound);
}
@span(return, 32) fn vd_chasep() -> u64 {
    return bufaddr(vd_chase);
}
@span(return, 32) fn vd_bddp() -> u64 {
    return bufaddr(vd_bdd);
}

@total fn vd_auth_find(ep: u64) -> u64 {
    let a = ep % VD_NA;
    if vd_auth_n[a] != 0 && vd_auth_ep[a] == ep {
        return a;
    }
    return U64_ALL;
}

@total @span(d, 32) fn vd_cand_find(d: u64) -> u64 {
    let c = 0;
    while c < VD_NC fuel VD_NC {
        if vd_cand_n[c] != 0 && ep_eq(cw_win(vd_cdigp(), VD_CDN, 32 * c, 32), d, 32) == 1 {
            return c;
        }
        c = c + 1;
    }
    return U64_ALL;
}

// Height and extra data of the block just cached at e: a boundary
// candidate, a dealer log of the epoch's DKG round, a step of the walk back
// from a later epoch.
@span(b, n) fn vd_block_epoch(e: u64, now: u64, b: u64, n: u64) -> u64 {
    sb_num[e] = U64_ALL;
    if ep_hdr(b, n) == 0 {
        return 0;
    }
    sb_num[e] = ep_h_num;
    if ep_len == 0 {
        return 0;
    }
    let dig = sb_digs(e);
    let h = ep_h_num;
    let xn = ep_h_xn;
    let x = ep_hx(xn);
    if vd_verbose >= 2 && xn > 0 {
        put('X');
        put(' ');
        put_num(h);
        put(' ');
        vd_puthex(dig, 32);
        put(' ');
        vd_puthex(x, xn);
        put(10);
        flush();
    }
    let last = ep_last(vd_epoch);
    if h == last {
        vd_cand_add(dig, x, xn);
    } else if xn > 0 && h < last && ep_of(h) == vd_epoch {
        dk_on_log(x, xn);
    }
    if vd_chase_on == 1 && ep_eq(dig, bufaddr(vd_chase), 32) == 1 {
        vd_walk(now);
    }
    return 0;
}

// A block at the epoch's last height: a boundary candidate when its extra
// data is the next epoch's outcome.
@span(dig, 32, x, xn) fn vd_cand_add(dig: u64, x: u64, xn: u64) -> u64 {
    if xn == 0 || xn > VD_OCAP || vd_cand_find(dig) != U64_ALL {
        return 0;
    }
    if ep_outcome(x, xn) != 1 || ep_o_epoch != wadd(vd_epoch, 1) {
        return 0;
    }
    let c = vd_cand_next % VD_NC;
    vd_cand_next = wadd(vd_cand_next, 1);
    ep_cpy(mem_sl(bufaddr(vd_cand), 131072, VD_OCAP * c, xn), x, xn);
    ep_cpy(cw_win(vd_cdigp(), VD_CDN, 32 * c, 32), dig, 32);
    vd_cand_n[c] = xn;
    return 1;
}

// One step of the walk back: the block vd_chase (bytes b, n).
@span(b, n) fn vd_walk_step(b: u64, n: u64) -> u64 {
    if ep_hdr(b, n) == 0 {
        vd_chase_on = 0;
        return 0;
    }
    let h = ep_h_num;
    let xn = ep_h_xn;
    let x = ep_hx(xn);
    let last = ep_last(vd_epoch);
    if h == last {
        vd_chase_on = 0;
        vd_cand_add(vd_chasep(), x, xn);
        vd_cand_auth = vd_cand_find(vd_chasep());
        return 0;
    }
    if h < last {
        vd_chase_on = 0;
        return 0;
    }
    let k = ep_of(h);
    if h == ep_last(k) && k < vd_chase_ep && xn > 0 && xn <= VD_OCAP {
        let par = ep_hpar();
        if ep_outcome(x, xn) == 1 && ep_o_epoch == wadd(k, 1) {
            let a = (k + 1) % VD_NA;
            vd_auth_ep[a] = k + 1;
            vd_auth_n[a] = xn;
            ep_cpy(mem_sl(bufaddr(vd_auth), 262144, VD_OCAP * a, xn), x, xn);
            ep_cpy(mem_sl(bufaddr(vd_auth_dig), 256, 32 * a, 32), bufaddr(vd_chase), 32);
        }
        ep_cpy(bufaddr(vd_chase), par, 32);
        return 1;
    }
    ep_cpy(bufaddr(vd_chase), ep_hpar(), 32);
    return 1;
}

// Walk back through the blocks held (the resolver's store), fetching the
// first one missing; its arrival continues the walk.
fn vd_walk(now: u64) -> u64 {
    let steps = 0;
    while vd_chase_on == 1 && steps < 1024 fuel 1024 {
        let s = rv_sfind(bufaddr(vd_chase));
        if s == U64_ALL {
            rv_want(bufaddr(vd_chase), now);
            return 0;
        }
        if s >= RV_NS {
            return 0;
        }
        let sl = rv_slen[s];
        vd_walk_step(mem_sl(rv_sbufg(), RV_SBUFN, RV_BMAX * s, sl), sl);
        steps = steps + 1;
    }
    return 0;
}

// A certificate of another epoch: one of a later epoch (BLS-checked against
// the identity, which a reshare keeps) means the network moved on without
// us; walk its block's ancestors back to our epoch's boundary.
fn vd_cert_later(now: u64) -> u64 {
    if cw_epoch <= vd_epoch || ep_len == 0 || cw_kind == VoteKind.Nullify {
        return 0;
    }
    // already catching up over the window to this epoch or a later one
    if vd_sy_later >= cw_epoch && node_sync_later(vd_epoch, vd_sy_later, now) == 1 {
        return 0;
    }
    if vd_chase_on == 1 || vd_cand_auth != U64_ALL {
        return 0;
    }
    if cwv_cert(vd_id()) != 1 {
        vd_cert_bad = wadd(vd_cert_bad, 1);
        return 0;
    }
    // the node catches up from its tip over the Finalized window, across
    // the boundaries; the voter follows it (vd_epoch_tick)
    if node_sync_later(vd_epoch, cw_epoch, now) == 1 {
        if vd_sy_later == 0 {
            na_eputs(bufaddr(vd_m_later), 64);
            na_enum(vd_epoch);
            na_eput(32);
            na_enum(cw_epoch);
            na_eput(10);
            na_eflush();
        }
        vd_sy_later = cw_epoch;
        return 0;
    }
    vd_sy_later = 0;
    vd_chase_on = 1;
    vd_chase_ep = cw_epoch;
    ep_cpy(bufaddr(vd_chase), cw_payload_s(), 32);
    na_eputs(bufaddr(vd_m_chase), 64);
    na_eput(10);
    na_eflush();
    vd_walk(now);
    return 0;
}

@total fn vd_put_epoch_line() -> u64 {
    put('E');
    put(' ');
    put_num(vd_epoch);
    put(' ');
    vd_puthex(vd_boundp(), 32);
    put(' ');
    if vd_hasshare == 1 {
        put('s');
        put('h');
        put('a');
        put('r');
        put('e');
        put(' ');
        put_num(vd_me);
    } else {
        put('n');
        put('o');
        put('s');
        put('h');
        put('a');
        put('r');
        put('e');
    }
    put(10);
    flush();
    return 0;
}

// Dealer logs of epoch in the blocks held (the resolver's store): blocks of
// an epoch that arrived before we entered it (catching up).
fn vd_rescan_logs(epoch: u64) -> u64 {
    if ep_len == 0 {
        return 0;
    }
    let s = 0;
    while s < RV_NS fuel RV_NS {
        let sl = rv_slen[s];
        if sl != 0 && ep_hdr(mem_sl(rv_sbufg(), RV_SBUFN, RV_BMAX * s, sl), sl) == 1 {
            if ep_h_xn > 0 && ep_of(ep_h_num) == epoch && ep_h_num < ep_last(epoch) {
                let xn = ep_h_xn;
                dk_on_log(ep_hx(xn), xn);
            }
        }
        s = s + 1;
    }
    // and the logs of the blocks the node committed (it may be epochs
    // ahead: a restart, a catch-up)
    vd_logs_node = wadd(vd_logs_node, node_logs(epoch));
    return 0;
}

// The epoch that ends: its counters, on stdout.
fn vd_put_epoch_end() -> u64 {
    na_eputs(bufaddr(vd_m_ep), 8);
    na_enum(vd_epoch);
    na_eputs(bufaddr(vd_m_epf), 8);
    na_enum(wsub(vd_fin, vd_ep_fin));
    na_eputs(bufaddr(vd_m_epm), 8);
    na_enum(wsub(vd_fin_mine, vd_ep_mine));
    na_eputs(bufaddr(vd_m_eps), 8);
    na_enum(wsub(vd_sent[0], vd_ep_sent[0]));
    na_eput(47);
    na_enum(wsub(vd_sent[1], vd_ep_sent[1]));
    na_eput(47);
    na_enum(wsub(vd_sent[2], vd_ep_sent[2]));
    na_eputs(bufaddr(vd_m_epd), 64);
    na_enum(dk_n_deal);
    na_eput(47);
    na_enum(dk_n_ack);
    na_eput(47);
    na_enum(dk_n_bad);
    na_eput(47);
    na_enum(dk_n_logs);
    na_eput(47);
    na_enum(dk_n_logbad);
    na_eput(47);
    na_enum(dk_n_logack);
    na_eput(47);
    na_enum(dk_n_rev);
    na_eput(47);
    na_enum(dk_n_used_rev);
    na_eputs(bufaddr(vd_m_dacks), 16);
    na_enum(dk_n_dacks);
    na_eput(10);
    na_eflush();
    put('E');
    put('P');
    put('O');
    put('C');
    put('H');
    put(' ');
    put_num(vd_epoch);
    put(' ');
    put_num(wsub(vd_fin, vd_ep_fin));
    put(' ');
    put_num(wsub(vd_fin_mine, vd_ep_mine));
    put(' ');
    put_num(wsub(vd_sent[0], vd_ep_sent[0]));
    put(' ');
    put_num(wsub(vd_sent[2], vd_ep_sent[2]));
    put(' ');
    put_num(dk_n_logack);
    put(10);
    flush();
    return 0;
}

// Add the keys of the set encoding at s (count n) that the peer set lacks,
// up to NP_MAX peers; removed validators stay (their votes map to no
// signer in vd_enter and are dropped).
@span(s, sn) fn vd_track(s: u64, sn: u64, n: u64) -> u64 {
    let k = 0;
    while k < n && k < 16 fuel 16 {
        let key = ep_set_key(s, sn, k);
        let i = 0;
        let have = 0;
        while i < vd_npeer fuel 16 {
            if ns_eq(vd_key(i), key, 32) == 1 {
                have = 1;
            }
            i = i + 1;
        }
        if have == 0 && vd_npeer < NP_MAX {
            ep_cpy(vd_key(vd_npeer), key, 32);
            // our own key (a validator that joins through a reshare):
            // never dialed, nothing sent to it
            if ns_eq(key, bufaddr(vd_mypk), 32) == 1 {
                np_me = vd_npeer;
            }
            vd_npeer = vd_npeer + 1;
            np_grow(vd_npeer);
            na_eputs(bufaddr(vd_m_track), 32);
            na_enum(vd_npeer - 1);
            na_eput(10);
            na_eflush();
        }
        k = k + 1;
    }
    return 0;
}

// Enter epoch (its outcome in vd_cur): participants, polynomial, share,
// certificate assembly, the DKG round, a fresh voter instance and its
// journal. restoring = 1 at start-up (the passive start rules apply), 0 at
// a boundary (vote from view 1 when we hold a share).
// The polynomial as the n-byte span ep_outcome checked: vd_poly (its offset
// in the outcome bufaddr(vd_cur)) / vd_pcn are set together in vd_enter.
@span(return, n) fn vd_poly_of(n: u64) -> u64 {
    if n != vd_pcn || n == 0 {
        rt_fatal(70);
    }
    return mem_sl(bufaddr(vd_cur), VD_OCAP, vd_poly, n);
}

// The n bytes at p, which ep_outcome pointed into the outcome at base.
@span(base, VD_OCAP, return, n) fn vd_inout(base: u64, p: u64, n: u64) -> u64 {
    return mem_sl(base, VD_OCAP, wsub(p, base), n);
}

@span(return, 96) fn vd_id() -> u64 {
    return mem_sl(bufaddr(vd_cur), VD_OCAP, vd_poly, 96);
}

// Whether this node is missing from the outcome's next player set.
fn vd_not_next() -> u64 {
    let nn = ep_o_nextn;
    if ep_set_find(ep_onextw(nn), nn, ep_o_nnext, bufaddr(vd_mypk)) == U64_ALL {
        return 1;
    }
    return 0;
}

// Enter epoch (bound: its boundary digest); hs 1: this node's share is in
// vd_share.
@span(bound, 32) fn vd_enter(epoch: u64, bound: u64, hs: u64, now: u64, restoring: u64) -> u64 {
    if ep_outcome(bufaddr(vd_cur), vd_curn) != 1 || ep_o_nplayers > NP_MAX {
        vd_die(30);
    }
    // a reshare that adds validators: its players and the next round's
    // join the peer set (commonware tracks both), so they are accepted
    // and dealt to
    let opn1850 = ep_o_playersn;
    vd_track(ep_oplayersw(opn1850), opn1850, ep_o_nplayers);
    let onn1851 = ep_o_nextn;
    vd_track(ep_onextw(onn1851), onn1851, ep_o_nnext);
    // the peers track this epoch's players and next players now: dial at
    // once whatever backoff an earlier refused or failed dial left, so a
    // next player a reshare adds reaches every dealer in the round's
    // first half (backed off to 60 s, it missed a 20-block epoch's round)
    let di = 0;
    while di < 16 fuel 16 {
        vd_dial_at[di] = 0;
        vd_dial_bo[di] = 0;
        di = di + 1;
    }
    vd_epoch = epoch;
    node_floor(epoch);
    ep_cpy(bufaddr(vd_bound), bound, 32);
    // the polynomial as an offset into the outcome (bufaddr(vd_cur))
    vd_poly = wsub(ep_o_coef, bufaddr(vd_cur));
    vd_pcn = ep_o_cn;
    vd_t = ep_o_t;
    let n = ep_o_nplayers;
    vd_n = n;
    let pn = ep_o_playersn;
    let pset = ep_oplayersw(pn);
    vd_me = ep_set_find(pset, pn, n, bufaddr(vd_mypk));
    // removed by a reshare: neither a player nor a next player of this
    // epoch after being a player (the others stop tracking our key; we
    // hold no share and have nothing to deal). It keeps following as an
    // observer while peers still feed it (vd_alone_tick)
    vd_gone = 0;
    if vd_me != U64_ALL {
        vd_was_player = 1;
    } else if vd_was_player == 1 && vd_not_next() == 1 {
        vd_gone = 1;
        vd_alone_t = now;
        vd_alone_p = wadd(vd_fin, vd_sync_ok);
        na_eputs(bufaddr(vd_m_left), 64);
        na_enum(epoch);
        na_eputs(bufaddr(vd_m_left2), 32);
        na_eput(10);
        na_eflush();
    }
    let i = 0;
    while i < 16 fuel 16 {
        vd_pmap[i] = U64_ALL;
        if i < vd_npeer {
            vd_pmap[i] = ep_set_find(pset, pn, n, vd_key(i));
        }
        vd_faulty[i] = 0;
        i = i + 1;
    }
    // the DKG round of this epoch (dealers = its players)
    let vcn = vd_pcn;
    let onn1902 = ep_o_nextn;
    let oon = ep_o_outn;
    dk_round(epoch, ep_o_full, vd_inout(bufaddr(vd_cur), ep_o_out, oon), oon, vd_poly_of(vcn), vcn, vd_t, pset, pn, n, ep_onextw(onn1902), onn1902, ep_o_nnext, 1);
    vd_rescan_logs(epoch);
    if ep_outcome(bufaddr(vd_cur), vd_curn) != 1 {
        vd_die(30);
    }
    cws_poly(vd_poly_of(vcn), vcn, vd_t);
    cws_have_sk = 0;
    vd_hasshare = 0;
    // members' share keys are computed when a vote of theirs is first
    // checked (vq_check): n G2 evaluations here stalled the loop as the
    // epoch's first views ran
    i = 0;
    while i < 16 fuel 16 {
        vd_spk_ok[i] = 0;
        i = i + 1;
    }
    if vd_me != U64_ALL {
        vd_spk_get(vd_me);
    }
    if hs == 1 && vd_me != U64_ALL {
        cws_set_share(bufaddr(vd_share));
        let mk = bufaddr(vd_mk);
        cws_my_pk(mk);
        if ns_eq(mk, vd_spk_get(vd_me), 96) == 1 {
            vd_hasshare = 1;
        } else {
            cws_have_sk = 0;
        }
    }
    cct_init(cw_win(vd_poly_of(vcn), vcn, 0, 96), vd_t, epoch);
    let me = vd_me;
    if me == U64_ALL {
        me = n;
    }
    sxv_init(0, n, me, 1, epoch, 0, vd_tmo, bound);
    sq_select(0);
    sq_reset(epoch);
    vd_sp_next = 0;
    let spi = 0;
    while spi < VD_SP fuel VD_SP {
        vd_sp_v[spi] = 0;
        spi = spi + 1;
    }
    sx_elector(0, SxElect.V1);
    let pnb = wmul(n, 32);
    sx_participants(0, mem_sl(pset, pn, 1, pnb), pnb);
    sx_now[0] = now;
    sx_deadline[0] = wadd(now, vd_tmo);
    ep_cpy(bufaddr(vd_lastfd), bound, 32);
    // per-epoch driver state
    vq_tail = vq_head;
    i = 0;
    while i < PS_W fuel PS_W {
        ps_view[i] = 0;
        ps_done[i] = 0;
        i = i + 1;
    }
    pq_tail = pq_head;
    vd_active_from = 0;
    vd_restored = 0;
    i = 0;
    while i < VD_NC fuel VD_NC {
        vd_cand_n[i] = 0;
        i = i + 1;
    }
    vd_cand_auth = U64_ALL;
    vd_chase_on = 0;
    // a boundary of this epoch met on an earlier walk back
    let a = vd_auth_find(wadd(epoch, 1));
    if a < VD_NA {
        let an = vd_auth_n[a];
        ep_cpy(mem_sl(bufaddr(vd_cand), 131072, 0, an), mem_sl(bufaddr(vd_auth), 262144, VD_OCAP * a, an), an);
        ep_cpy(mem_sl(bufaddr(vd_cand_dig), 128, 0, 32), mem_sl(bufaddr(vd_auth_dig), 256, 32 * a, 32), 32);
        vd_cand_n[0] = an;
        vd_cand_next = 1;
        vd_cand_auth = 0;
        vd_auth_n[a] = 0;
    }
    // the voter's journal of this epoch
    if vd_jpath != 0 {
        if jr_fd != 0 {
            sys_close(jr_fd);
            jr_fd = 0;
        }
        let jp = vd_jpath;
        vd_jcsel = 0;
        if epoch > 0 {
            jp = 0;
            if vd_jpath_e(epoch) == 1 {
                vd_jcsel = 1;
                jp = bufaddr(vd_jcb);
            }
        }
        vd_jcur = jp;
        let jn = vd_read_opt(jp, sx_jbuf_m(), SX_JCAP);
        if jn != U64_ALL && jn >= SX_JREC {
            sx_jlen[0] = jn - jn % SX_JREC;
            sx_restore(now);
            vd_restored = 1;
        }
        // O_WRONLY|O_CREAT|O_APPEND
        let fd = sys_open(jp, 1089, 420);
        if sk_bad(fd) {
            vd_die(9);
        }
        jr_fd = fd;
    }
    // the DKG journal: dealings of this round
    if vd_dpath != 0 {
        if dk_jfd != 0 {
            sys_close(dk_jfd);
            dk_jfd = 0;
        }
        let fl = 577;
        if restoring == 1 {
            let dn = vd_read_opt(vd_dpath, bufaddr(vd_dbuf), VD_DCAP);
            if dn <= VD_DCAP {
                dk_replay(bufaddr(vd_dbuf), dn);
            }
            fl = 1089;
        }
        let fd = sys_open(vd_dpath, fl, 384);
        if sk_bad(fd) {
            vd_die(10);
        }
        dk_jfd = fd;
    }
    if restoring == 0 && vd_hasshare == 1 {
        sx_passive[0] = 0;
        vd_active_from = 1;
    }
    // deal in this epoch's round with our share (players ack; the log
    // reaches no block: only a proposer includes its own)
    vd_dealt = 0;
    vd_dlogn = 0;
    vd_deal_last = 0;
    // the dealing (t G2 commitments, n evaluations) starts at once: a view
    // we lead early in the epoch waits for our log (val_glue vg_log_hold)
    dk_d_on = 0;
    vd_deal_due = 0;
    if vd_hasshare == 1 {
        vd_deal_due = now + VD_DEAL_DELAY;
    }
    vd_ep_fin = vd_fin;
    vd_ep_mine = vd_fin_mine;
    vd_ep_sent[0] = vd_sent[0];
    vd_ep_sent[1] = vd_sent[1];
    vd_ep_sent[2] = vd_sent[2];
    dk_n_deal = 0;
    dk_n_ack = 0;
    dk_n_bad = 0;
    dk_n_logs = 0;
    dk_n_logbad = 0;
    dk_n_logack = 0;
    dk_n_rev = 0;
    dk_n_used_rev = 0;
    vd_put_epoch_line();
    return 0;
}

// The boundary block (candidate c) is final: finish the DKG round with its
// outcome, persist the new epoch and enter it.
var vd_m_trans: [u8; 32] = "sx_validator: transition ms ";
fn vd_transition(now: u64, c: u64) -> u64 {
    let t0 = sk_now_ms();
    if c >= VD_NC {
        // never: c is a found candidate
        vd_die(31);
        return 0;
    }
    let n = vd_cand_n[c];
    ep_cpy(mem_sl(bufaddr(vd_nxt), VD_OCAP, 0, n), mem_sl(bufaddr(vd_cand), 131072, VD_OCAP * c, n), n);
    vd_nxtn = n;
    ep_cpy(bufaddr(vd_nxt_dig), cw_win(vd_cdigp(), VD_CDN, 32 * c, 32), 32);
    if ep_outcome(bufaddr(vd_nxt), vd_nxtn) != 1 {
        vd_die(31);
    }
    let ok = 0;
    // A failed round carries the Output forward (Tempo keeps the shares):
    // the next epoch's Output is byte for byte ours.
    let carried = 0;
    let no = ep_o_out;
    let non = ep_o_outn;
    if ep_outcome(bufaddr(vd_cur), vd_curn) == 1 && ep_o_outn == non && ep_eq(vd_inout(bufaddr(vd_cur), ep_o_out, non), vd_inout(bufaddr(vd_nxt), no, non), non) == 1 {
        carried = 1;
    }
    ep_outcome(bufaddr(vd_nxt), vd_nxtn);
    if carried == 1 {
        if vd_hasshare == 1 {
            ok = 1;
            ep_cpy(dk_share_m(), bufaddr(vd_share), 32);
        }
        dk_why = DkWhy.Round;
    } else {
        let ocn = ep_o_cn;
        let opn2088 = ep_o_playersn;
        let odn = ep_o_dealersn;
        ok = dk_finish(ep_coef(ocn), ocn, ep_o_t, ep_odealersw(odn), odn, ep_o_ndealers, ep_oplayersw(opn2088), opn2088, ep_o_nplayers);
    }
    vd_put_epoch_end();
    let hs = 0;
    if ok == 1 {
        hs = 1;
        ep_cpy(vd_sharep(), dk_share_m(), 32);
    } else {
        na_eputs(bufaddr(vd_m_why), 32);
        na_enum(dk_why);
        na_eput(10);
        na_eflush();
    }
    if vd_epath != 0 {
        let epn = vd_epathn;
        if ep_save(vd_eps(epn), epn, wadd(vd_epoch, 1), bufaddr(vd_nxt_dig), hs, vd_sharep(), bufaddr(vd_nxt), vd_nxtn) == 0 {
            vd_die(32);
        }
    }
    ep_cpy(bufaddr(vd_cur), bufaddr(vd_nxt), n);
    vd_curn = n;
    vd_epochs = wadd(vd_epochs, 1);
    let t1 = sk_now_ms();
    vd_enter(wadd(vd_epoch, 1), bufaddr(vd_nxt_dig), hs, now, 0);
    // the round's finish and the epoch's entry (dealing included): the
    // loop does nothing else meanwhile
    na_eputs(bufaddr(vd_m_trans), 32);
    na_enum(wsub(t1, t0));
    na_eput(32);
    na_enum(wsub(sk_now_ms(), t1));
    na_eput(10);
    na_eflush();
    return 1;
}

// Our dealing to every player that has not acked it, each second until
// our signed log (checked as a log) is built. Tempo's dealer builds it at
// the epoch's midpoint (the first finalized block of the Midpoint phase)
// whatever acks it has, but its verify takes a dealer's log in any block
// of the epoch but the boundary, checking only that the block's proposer
// is the dealer and the log's signature (application verify,
// verify_dealer_log: no phase, no ack count), and its players record logs
// from every finalized block of the epoch (record_finalized_header). So we
// build it once it carries our dealing (at most max_reveals = (n - 1) / 3
// players unacked; more makes it a TooManyReveals log, which no round can
// use) and either every player acked, or every player we are connected
// to acked (the others are down: their shares are revealed), or the acks
// stopped (none new for VD_LOG_QUIET ms of resending), or the midpoint
// passed. We deal as soon as we enter the epoch (VD_DEAL_DELAY), so the
// log is usually built within a few hundred ms, and a view we lead before
// then waits for it (val_glue's vg_log_hold). Finalizations arrive in
// bursts, so the midpoint can pass before the acks are in: we then keep
// dealing and build the log when they are, up to the boundary. An early log gives our
// dealing every view we lead before the boundary; it is the log the
// midpoint would build unless a player acks after it (its share is then
// revealed, as for one that never acks, and the log still counts).
const VD_DEAL_DELAY = 0;
const VD_LOG_QUIET = 1200;
var vd_deal_due: u64;
var vd_dack_n: u64;
var vd_dack_at: u64;
// Players we are connected to (or are) that have not acked our dealing.
fn vd_live_unacked() -> u64 {
    let n = 0;
    let i = 0;
    while i < vd_npeer fuel 16 {
        let j = dk_pfind(vd_key(i));
        if j < DK_MAXD && dk_dacked[j] == 0 && (i == np_me || np_fd[i] != U64_ALL) {
            n = wadd(n, 1);
        }
        i = i + 1;
    }
    return n;
}

fn vd_deal_tick(now: u64) -> u64 {
    if vd_deal_due != 0 && now >= vd_deal_due {
        vd_deal_due = 0;
        if vd_hasshare == 1 {
            dk_deal_start(1, vd_sharep());
            vd_dack_n = dk_n_dacks;
            vd_dack_at = now;
        }
    }
    if dk_d_on == 0 || vd_dealt == 1 || ep_len == 0 {
        return 0;
    }
    if dk_n_dacks != vd_dack_n {
        vd_dack_n = dk_n_dacks;
        vd_dack_at = now;
    }
    let mid = 0;
    if vd_ep_h >= wadd(ep_first(vd_epoch), ep_len / 2) && vd_ep_h != U64_ALL {
        mid = 1;
    }
    let build = 0;
    if dk_n_dacks >= dk_np {
        build = 1;
    } else if dk_np - dk_n_dacks <= (dk_np - 1) / 3 {
        if mid == 1 || (vd_deal_last != 0 && now >= wadd(vd_dack_at, VD_LOG_QUIET)) || vd_live_unacked() == 0 {
            build = 1;
        }
    }
    if build == 1 {
        vd_dealt = 1;
        vd_dlogn = dk_deal_log(bufaddr(vd_dlog));
        let ln = vd_dlogn;
        let ok = dk_on_log(bufaddr(vd_dlog), ln);
        na_eputs(bufaddr(vd_m_deal), 64);
        na_enum(vd_epoch);
        na_eputs(bufaddr(vd_m_dacks), 16);
        na_enum(dk_n_dacks);
        na_eput(47);
        na_enum(dk_np);
        na_eputs(bufaddr(vd_m_dlog), 32);
        na_enum(ln);
        na_eput(47);
        na_enum(ok);
        na_eputs(bufaddr(vd_m_dath), 16);
        na_enum(vd_ep_h);
        na_eput(10);
        na_eflush();
        return 0;
    }
    if now < wadd(vd_deal_last, 1000) {
        return 0;
    }
    vd_deal_last = now;
    let i = 0;
    while i < vd_npeer fuel 16 {
        let j = dk_pfind(vd_key(i));
        if j < DK_MAXD && dk_dacked[j] == 0 {
            let k = dk_deal_msg(j);
            if k > 0 {
                np_send(i, 5, dk_epoch, mem_sl(dk_dmsg_m(), DK_MSGN, 0, k), k);
            }
        }
        i = i + 1;
    }
    return 0;
}

// Between handlers: has the voter finalized the boundary (or did a later
// epoch's certificate lead back to it)? A finalized digest whose block we
// do not hold is fetched: it may be the boundary.
fn vd_epoch_tick(now: u64) -> u64 {
    if ep_len == 0 {
        return 0;
    }
    let fd = mem_sl(sx_findig_m(), SX_IDN, 0, 32);
    let c = vd_cand_find(fd);
    if c == U64_ALL {
        c = vd_cand_auth;
    }
    // a boundary the node committed (finalized, or from the operator's
    // RPC at start): no walk back needed
    if c == U64_ALL {
        let xn = vd_node_boundary(vd_epoch, bufaddr(vd_bdd), bufaddr(vd_bdx), VD_OCAP);
        if xn > 0 {
            vd_cand_add(vd_bddp(), bufaddr(vd_bdx), xn);
            c = vd_cand_find(vd_bddp());
            if c != U64_ALL {
                vd_bd_node = wadd(vd_bd_node, 1);
            }
        }
    }
    if c != U64_ALL {
        vd_transition(now, c);
        return 1;
    }
    if ep_eq(fd, bufaddr(vd_lastfd), 32) == 0 {
        ep_cpy(bufaddr(vd_lastfd), fd, 32);
        let e = sb_find(fd);
        if e == U64_ALL {
            rv_want(fd, wadd(now, VD_FETCH_CERT));
        } else if e < VD_NB && sb_num[e] != U64_ALL {
            vd_ep_h = sb_num[e];
        }
    }
    return 0;
}

// Not a player of this epoch (an observer, or a next player a reshare
// adds): tempo's peers dial only players, so dial every peer we hold no
// connection to, at its address in the validator config.
// 1 when the 32-byte key a sorts before b
fn vd_klt(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x != y {
            return x < y;
        }
        i = i + 1;
    }
    return 0;
}

// Every VD_ACT_MS the active validators of the committed state join the
// peer set (vd_track), as tempo's peer manager accepts them as secondary
// peers: a validator just added is reached and fed before the boundary
// that names it a next player (accepted only from there, it had to catch
// up a whole epoch over the resolver and missed its round).
const VD_ACT_MS = 5000;
var vd_act: [u8; VD_ACTN];
var vd_act_last: u64;
const VD_ACTN = 16 + 32 * EP_MAXSET;

// vd_act as the VD_ACTN-byte buffer vd_dial_tick allocates.
@span(return, VD_ACTN) fn vd_actp() -> u64 {
    return bufaddr(vd_act);
}

fn vd_dial_tick(now: u64) -> u64 {
    if now < wadd(vd_dial_last, VD_DIAL_TICK) {
        return 0;
    }
    vd_dial_last = now;
    if now >= wadd(vd_act_last, VD_ACT_MS) {
        vd_act_last = now;
        let na = node_active(vd_actp());
        if na > 0 {
            vd_track(vd_actp(), VD_ACTN, na);
        }
    }
    let i = 0;
    while i < vd_npeer fuel 16 {
        let k = vd_keyp(i);
        if i != np_me && np_fd[i] == U64_ALL && now >= vd_dial_at[i] && (vd_me == U64_ALL || vd_klt(bufaddr(vd_mypk), k) == 1) {
            let a = node_peer_addr(k);
            if a != U64_ALL {
                if np_dial(i, a >> 16, a & 65535) == 1 {
                    vd_dial_bo[i] = 0;
                    vd_dial_at[i] = wadd(now, VD_DIAL_MS);
                    na_eputs(bufaddr(vd_m_dial), 32);
                    na_enum(i);
                    na_eput(10);
                    na_eflush();
                } else {
                    let bo = vd_dial_bo[i] * 2;
                    if bo < VD_DIAL_MS {
                        bo = VD_DIAL_MS;
                    }
                    if bo > VD_DIAL_MAX {
                        bo = VD_DIAL_MAX;
                    }
                    // no player: nobody dials us, so keep trying every
                    // VD_DIAL_MS (peers still loading at start-up backed a
                    // validator a reshare adds off for 35 s, past its round)
                    if vd_me == U64_ALL {
                        bo = VD_DIAL_MS;
                    }
                    vd_dial_bo[i] = bo;
                    vd_dial_at[i] = wadd(now, bo);
                }
                now = sk_now_ms();
            }
        }
        i = i + 1;
    }
    return 0;
}

// A removed validator (vd_gone) with no connected peer, or no
// finalization or catch-up block fed, for vd_alone_ms: the node writes
// its committed state to JOURNAL.snap (node_stop), then exits 3, so the
// launcher (scripts/node-devnet/tl-validator-full.sh) follows the chain
// from an RPC, resuming from that snapshot, rather than stalling here.
fn vd_alone_tick(now: u64) -> u64 {
    if vd_gone == 0 {
        return 0;
    }
    let p = wadd(vd_fin, vd_sync_ok);
    if np_connected() > 0 && p != vd_alone_p {
        vd_alone_t = now;
        vd_alone_p = p;
        return 0;
    }
    if now < wadd(vd_alone_t, vd_alone_ms) {
        return 0;
    }
    na_eputs(bufaddr(vd_m_alone), 64);
    na_enum(vd_alone_ms);
    na_eputs(bufaddr(vd_m_alone2), 48);
    na_eput(10);
    na_eflush();
    vd_stats();
    vd_snap_stop();
    flush();
    exit(3);
    return 0;
}

fn vd_stats() -> u64 {
    na_eputs(bufaddr(vd_m_stat), 16);
    na_eputs(bufaddr(vd_m_conn), 8);
    na_enum(np_connected());
    na_eputs(bufaddr(vd_m_view), 8);
    na_enum(sx_view[0]);
    na_eputs(bufaddr(vd_m_fin), 8);
    na_enum(vd_fin);
    na_eput(47);
    na_enum(vd_fin_mine);
    na_eputs(bufaddr(vd_m_out), 16);
    na_enum(vd_sent[0]);
    na_eput(47);
    na_enum(vd_sent[1]);
    na_eput(47);
    na_enum(vd_sent[2]);
    na_eputs(bufaddr(vd_m_in), 16);
    na_enum(vd_vin);
    na_eputs(bufaddr(vd_m_bls), 24);
    na_enum(vd_bls_ok);
    na_eput(47);
    na_enum(vd_bls_bad);
    na_eput(47);
    na_enum(vd_bls_batn);
    na_eputs(bufaddr(vd_m_cert), 16);
    na_enum(vd_cert_ok);
    na_eput(47);
    na_enum(vd_cert_bad);
    na_eputs(bufaddr(vd_m_blk), 16);
    na_enum(vd_blocks);
    na_eputs(bufaddr(vd_m_ver), 16);
    na_enum(vd_ver_ok);
    na_eput(47);
    na_enum(vd_ver_no);
    na_eputs(bufaddr(vd_m_seed), 16);
    na_enum(vd_seeds);
    na_eputs(bufaddr(vd_m_mk), 32);
    na_enum(cct_made[0]);
    na_eput(47);
    na_enum(cct_made[1]);
    na_eput(47);
    na_enum(cct_made[2]);
    na_eput(47);
    na_enum(wadd(wadd(cct_fwd[0], cct_fwd[1]), cct_fwd[2]));
    na_eput(47);
    na_enum(cct_vbad);
    na_eputs(bufaddr(vd_m_ch), 16);
    na_enum(vd_ch3);
    na_eput(47);
    na_enum(vd_ch4);
    na_eput(47);
    na_enum(vd_choth);
    na_eputs(bufaddr(vd_m_fetch), 64);
    na_enum(rv_reqs);
    na_eput(47);
    na_enum(rv_resps);
    na_eput(47);
    na_enum(rv_errs);
    na_eput(47);
    na_enum(rv_tmos);
    na_eput(47);
    na_enum(rv_bad);
    na_eput(47);
    na_enum(rv_got);
    na_eput(47);
    na_enum(rv_late);
    na_eput(47);
    na_enum(vd_wantv);
    na_eputs(bufaddr(vd_m_serve), 32);
    na_enum(rv_inreq);
    na_eput(47);
    na_enum(rv_served);
    na_eput(47);
    na_enum(rv_serr);
    na_eputs(bufaddr(vd_m_sr), 64);
    na_enum(sq_reqs);
    na_eput(47);
    na_enum(sq_resps);
    na_eput(47);
    na_enum(sq_errs);
    na_eput(47);
    na_enum(sq_tmos);
    na_eput(47);
    na_enum(sq_bad);
    na_eput(47);
    na_enum(sq_got);
    na_eput(47);
    na_enum(sq_unres);
    na_eput(47);
    na_enum(vd_sr_fed);
    na_eput(47);
    na_enum(vd_sr_want);
    na_eputs(bufaddr(vd_m_srs), 16);
    na_enum(sq_inreq);
    na_eput(47);
    na_enum(sq_served);
    na_eput(47);
    na_enum(sq_serr);
    if vd_drop1 != 0 {
        na_eputs(bufaddr(vd_m_d1), 16);
        na_enum(vd_drop1n);
    }
    rv_stats();
    na_eputs(bufaddr(vd_m_epn), 16);
    na_enum(vd_epoch);
    na_eput(47);
    na_enum(vd_ep_h);
    na_eput(47);
    na_enum(vd_hasshare);
    na_eputs(bufaddr(vd_m_busy), 16);
    na_enum(vd_busy_max);
    vd_busy_max = 0;
    na_eputs(bufaddr(vd_m_dkg), 32);
    na_enum(vd_ch5);
    na_eput(47);
    na_enum(dk_n_deal);
    na_eput(47);
    na_enum(dk_n_ack);
    na_eput(47);
    na_enum(dk_n_logs);
    na_eput(47);
    na_enum(dk_n_logack);
    na_eputs(bufaddr(vd_m_b3), 39);
    na_enum(np_b3_done);
    na_eput(47);
    na_enum(vd_div(np_b3_ahead, np_b3_n) / 1024);
    na_eput(47);
    na_enum(np_b3_amax / 1024);
    na_eput(47);
    na_enum(vd_div(np_b3_out, np_b3_done));
    na_eput(47);
    na_enum(np_b3_omax);
    na_eputs(bufaddr(vd_m_lu), 59);
    let li = 0;
    while li < VD_LU fuel 21 {
        if li > 0 {
            na_eput(47);
        }
        na_enum(vd_lu[li] / 1000);
        li = li + 1;
    }
    if np_nq == 1 {
        na_eputs(bufaddr(vd_m_nq), 48);
        na_enum(wadd(np_nq_stat(4), np_nq_stat(11)));
        let qk = 5;
        while qk < 11 fuel 6 {
            na_eput(47);
            if qk == 7 {
                na_enum(np_nq_stat(10));
            } else if qk == 10 {
                na_enum(np_nq_stat(12));
            } else {
                na_enum(np_nq_stat(qk));
            }
            qk = qk + 1;
        }
        na_eputs(bufaddr(vd_m_nq2), 32);
        na_enum(np_nq_stat(14));
        na_eput(47);
        na_enum(np_nq_stat(13));
        na_eput(47);
        na_enum(np_nq_stat(15));
    }
    if np_pf_on == 1 {
        vd_np_stats();
    }
    na_eput(10);
    na_eflush();
    return 0;
}

fn main() -> u64 {
    if argc() < 5 {
        na_eputs(bufaddr(vd_m_use), 144);
        na_eput(10);
        na_eflush();
        return 2;
    }
    let port = na_num(1);
    let sk = bufaddr(vd_skb);
    na_hex_s(2, sk, 32);
    vd_sk = sk;
    let sharep = sys_argv(3);
    let genp = sys_argv(4);
    let secs = 60;
    if argc() > 5 {
        secs = na_num(5);
    }
    let jpath = 0;
    if argc() > 6 {
        // the journal path, copied into vd_jbuf so it has a known span
        vd_argcpy(6, bufaddr(vd_jbuf), VD_JCAP);
        jpath = bufaddr(vd_jbuf);
        // the RPC's block ring in a file beside it (node/rpc.tl rs_fset)
        rs_fset(bufaddr(vd_jbuf), VD_JCAP);
    }
    let tmo = 2000;
    if argc() > 7 {
        tmo = na_num(7);
    }
    vd_tmo = tmo;
    if argc() > 8 {
        vd_verbose = na_num(8);
    }
    if argc() > 9 {
        vd_drop3 = na_num(9);
    }
    vd_fetch = 300;
    if argc() > 10 {
        vd_fetch = na_num(10);
    }
    vd_drop1k = 5;
    if argc() > 11 {
        vd_drop1 = na_num(11);
    }
    if argc() > 12 {
        vd_drop1k = na_num(12);
    }
    vd_alone_ms = 20000;
    if argc() > 13 {
        vd_alone_ms = na_num(13);
    }
    // genesis: epoch 0's outcome (polynomial and players) and the epoch length
    let g = mem_alloc8(16777216);
    let gn = sys_read_file(genp, g, 16777216);
    if gn > 16777216 {
        vd_die(2);
        return 0;
    }
    let k = vd_find(g, gn, 0, bufaddr(vd_extra), 16);
    if k == U64_ALL {
        vd_die(2);
    }
    k = vd_find(g, gn, k, bufaddr(vd_0x), 8);
    if k == U64_ALL {
        vd_die(2);
        return 0;
    }
    let xo = wadd(k, 2);
    let xl = 0;
    while xl < 1048576 && wadd(xo, xl) < gn && ep_get8(g, gn, wadd(xo, xl)) != 34 fuel 1048576 {
        xl = xl + 1;
    }
    let xn = xl;
    let x = mem_sl(g, gn, xo, xn);
    if xl / 2 > VD_OCAP {
        vd_die(3);
    }
    let un = na_unhex(x, xn, bufaddr(vd_cur), VD_OCAP);
    if un > VD_OCAP {
        vd_die(3);
        return 0;
    }
    vd_curn = un;
    if ep_outcome(bufaddr(vd_cur), vd_curn) != 1 || ep_o_epoch != 0 || ep_o_nplayers > NP_MAX {
        vd_die(3);
    }
    // vd_die above does not return; the check lets the prover see the bound
    let np0 = ep_o_nplayers;
    if np0 <= NP_MAX {
        vd_npeer = np0;
    }
    // room for players a later reshare adds (vd_track)
    let opn = ep_o_playersn;
    let knb = 32 * vd_npeer;
    ep_cpy(mem_sl(bufaddr(vd_keys), 512, 0, knb), mem_sl(ep_oplayersw(opn), opn, 1, knb), knb);
    let el = vd_find(g, gn, 0, bufaddr(vd_epochlen), 16);
    if el != U64_ALL {
        let p = wadd(el, 11);
        let it = 0;
        while it < 16 && vd_gq(g, gn, p) == 1 fuel 16 {
            it = it + 1;
            p = wadd(p, 1);
        }
        let v = 0;
        let jt = 0;
        while jt < 20 && ep_get8(g, gn, p) >= 48 && ep_get8(g, gn, p) <= 57 fuel 20 {
            jt = jt + 1;
            v = wadd(wmul(v, 10), wsub(ep_get8(g, gn, p), 48));
            p = wadd(p, 1);
        }
        ep_len = v;
    }
    // our key and index among the genesis players (the peer set)
    let c0 = mem_alloc8(NS_BYTES);
    nc_init(c0, 0, 0, sk);
    ep_cpy(bufaddr(vd_mypk), mem_sl(c0, NS_BYTES, NS_PK, 32), 32);
    let gme = U64_ALL;
    let i = 0;
    while i < vd_npeer fuel 16 {
        if ns_eq(vd_key(i), bufaddr(vd_mypk), 32) == 1 {
            gme = i;
        }
        i = i + 1;
    }
    // share: "-" or a missing file is none (a validator that joins
    // through a reshare follows as an observer until a round deals it one);
    // a share needs our key among the genesis players
    let hs = 1;
    if load8(sharep) == 45 && load8(sharep + 1) == 0 {
        hs = 0;
    }
    let sh = bufaddr(vd_shb);
    let raw = bufaddr(vd_raw);
    if hs == 1 {
        let shn = sys_read_file(sharep, sh, 255);
        if shn == U64_ALL {
            hs = 0;
        } else {
            if gme == U64_ALL {
                vd_die(4);
            }
            if shn < 68 {
                vd_die(5);
            }
            // a share file whose key is not 33 bytes of hex is refused
            if na_unhex(sh + 2, 66, raw, 40) != 33 {
                vd_die(5);
            }
            if load8(raw) != gme {
                vd_die(6);
            }
        }
    }
    let nsb = bufaddr(vd_ns);
    cwv_init(nsb, 5);
    na_eputs(bufaddr(vd_m_me), 32);
    na_enum(gme);
    na_eputs(bufaddr(vd_m_of), 8);
    na_enum(vd_npeer);
    na_eputs(bufaddr(vd_m_eps2), 16);
    na_enum(ep_len);
    na_eput(10);
    na_eflush();
    // stream namespace: union_unique("TEMPO", "_P2P") || "_STREAM"
    let ns = bufaddr(vd_nsp);
    store8(ns, 5);
    i = 0;
    while i < 5 fuel 5 {
        store8(ns + 1 + i, vd_ns[i]);
        i = i + 1;
    }
    let suf = bufaddr(vd_suf);
    store8(suf, 95);
    store8(suf + 1, 80);
    store8(suf + 2, 50);
    store8(suf + 3, 80);
    store8(suf + 4, 95);
    store8(suf + 5, 83);
    store8(suf + 6, 84);
    store8(suf + 7, 82);
    store8(suf + 8, 69);
    store8(suf + 9, 65);
    store8(suf + 10, 77);
    i = 0;
    while i < 11 fuel 11 {
        store8(ns + 6 + i, load8(suf + i));
        i = i + 1;
    }
    npv_init(sk, ns, 17, bufaddr(vd_keys), vd_npeer, gme);
    // a port the previous validator on it still holds for a moment: a
    // child sharing its file table (the network sender, CLONE_FILES) or
    // tearing down its mappings at exit keeps the listener open until it is
    // gone (the kernel releases files after memory), so try again for up
    // to 5 s before failing 8
    let lt = 0;
    while lt < 50 && np_listen(port) == 0 fuel 50 {
        sk_sleep_ms(100);
        lt = lt + 1;
    }
    if lt == 50 {
        vd_die(8);
    }
    // blocks and votes
    fr_init();
    keccak_init();
    rv_init(sk_now_ms());
    sq_init();
    rv_trace = vd_verbose;
    if jpath != 0 {
        rv_open(bufaddr(vd_jbuf), ep_strlen(bufaddr(vd_jbuf), VD_JCAP));
    }
    dk_init(sk, bufaddr(vd_mypk));
    // the epoch to start in: the state file's, else epoch 0 from genesis
    let gen = bufaddr(vd_gen);
    if jpath != 0 {
        vd_jpath = jpath;
        // "JOURNAL.epoch", "JOURNAL.dkg", "JOURNAL.snap"
        vd_epathn = vd_mkpath(bufaddr(vd_jbuf), VD_JCAP, bufaddr(vd_t_ep), 8);
        vd_epath = 0;
        if vd_epathn != 0 {
            vd_epath = bufaddr(vd_epb);
        }
        vd_dpath = ep_path(bufaddr(vd_jbuf), VD_JCAP, bufaddr(vd_t_dkg), 4, U64_ALL);
        vd_spathn = vd_mkpathb(bufaddr(vd_spb), bufaddr(vd_jbuf), VD_JCAP, bufaddr(vd_t_snap), 8);
        vd_spath = 0;
        if vd_spathn != 0 {
            vd_spath = bufaddr(vd_spb);
        }
        // the node keeps the dealer logs from the epoch we resume in
        if ep_load(vd_epath) == 1 {
            node_floor(ep_s_epoch);
        }
    }
    vd_node_start(gen);
    let now = sk_now_ms();
    if vd_epath != 0 && ep_load(vd_epath) == 1 && ep_s_epoch > 0 && ep_s_outn <= VD_OCAP {
        let son = ep_s_outn;
        ep_cpy(mem_sl(bufaddr(vd_cur), VD_OCAP, 0, son), mem_sl(bufaddr(ep_sbuf), 33024, 96, son), son);
        vd_curn = ep_s_outn;
        let ss = 0;
        if ep_s_hasshare == 1 {
            ss = 1;
            ep_cpy(bufaddr(vd_share), mem_sl(bufaddr(ep_sbuf), 33024, 56, 32), 32);
        }
        let b = bufaddr(vd_lb);
        ep_cpy(b, mem_sl(bufaddr(ep_sbuf), 33024, 16, 32), 32);
        vd_enter(ep_s_epoch, b, ss, now, 1);
    } else if hs == 1 {
        ep_cpy(bufaddr(vd_share), mem_sl(raw, 40, 1, 32), 32);
        vd_enter(0, gen, 1, now, 1);
        if vd_hasshare == 0 {
            vd_die(7);
        }
    } else {
        // no share: from the node input's last boundary (its blocks are
        // final), else from genesis
        if vd_in_n != 0 && vd_in_n <= VD_OCAP && ep_outcome(bufaddr(vd_in_x), vd_in_n) == 1 && ep_o_epoch == vd_in_ep && ep_o_nplayers <= 16 {
            ep_cpy(bufaddr(vd_cur), bufaddr(vd_in_x), vd_in_n);
            vd_curn = vd_in_n;
            vd_enter(vd_in_ep, bufaddr(vd_in_dig), 0, now, 1);
        } else {
            vd_enter(0, gen, 0, now, 1);
        }
        na_eputs(bufaddr(vd_m_join), 64);
        na_enum(vd_epoch);
        na_eput(10);
        na_eflush();
    }
    let start = now;
    let last_stat = now;
    let last_tick = now;
    let wait = 20;
    let burst = 0;
    let ihot = 0;
    let end = wadd(start, wmul(secs, 1000));
    let turns = 0;
    while now < end && turns < 4294967296 fuel 4294967296 {
        turns = turns + 1;
        let u0 = sk_now_us();
        let got = np_poll(wait);
        let u1 = sk_now_us();
        now = u1 / 1000;
        let t_poll = now;
        // Consensus first: transaction intake (the queue of peers'
        // transactions and the RPC's requests, node/val_glue.tl
        // node_intake, about 2 ms a call) runs only when no message was
        // waiting, or after VD_BURST messages in a row, so a vote, block
        // or certificate waits behind at most one intake slice, never
        // behind the flood. Channel 6 below only queues.
        if got == 0 || burst >= VD_BURST {
            burst = 0;
            let ui = sk_now_us();
            ihot = vd_node_intake(now);
            now = sk_now_ms();
            vd_lu_add(17, wsub(sk_now_us(), ui));
        } else {
            burst = burst + 1;
        }
        // a busy node (its intake, its RPC) waits less
        let ud = sk_now_us();
        let hot = vd_node_idle(now);
        vd_lu_add(18, wsub(sk_now_us(), ud));
        if ihot > hot {
            hot = ihot;
        }
        wait = 20;
        if hot == 2 {
            wait = 0;
        } else if hot == 1 {
            wait = 1;
        }
        let uh = sk_now_us();
        if got == 0 {
            vd_lu_add(16, wsub(u1, u0));
        }
        if got == 1 {
            let lch = np_ch;
            if lch > 7 {
                lch = 7;
            }
            vd_lu_add(lch, wsub(u1, u0));
            // the message as a span inside the receive buffer (halts if not)
            let mn = np_len;
            let m = mem_sl(np_g_buf(), NP_RCAP, wsub(np_msg, np_buf), mn);
            if np_ch == 0 {
                vd_on_vote(now, m, mn);
            } else if np_ch == 1 {
                vd_on_cert(now, m, mn);
            } else if np_ch == 2 {
                vd_ch2 = wadd(vd_ch2, 1);
                if sq_decode(m, mn) == 1 {
                    if sq_kind == 0 {
                        let sk2 = sq_answer(np_epoch, m);
                        np_send(np_from, 2, np_epoch, sq_txb(), sk2);
                    } else if np_epoch == vd_epoch && sq_on_resp(np_from, now) == 3 {
                        let sl2 = sq_len;
                        vd_on_srcert(now, mem_sl(m, mn, sq_off, sl2), sl2);
                    }
                }
            } else if np_ch == 3 {
                // TL_NETPROF: up to the end of node_block's vt_node_block
                // (node/val_glue.tl closes it), else to sx_on_block
                np_pf_ib(NP_PF_CH3R);
                vd_ch3 = wadd(vd_ch3, 1);
                vd_rx3(mn);
                if vd_drop3 == 0 {
                    vd_on_block(now, m, mn);
                }
                np_pf_iclose_mk(NP_PF_CH3R);
            } else if np_ch == 4 {
                vd_ch4 = wadd(vd_ch4, 1);
                let rr = rv_on_msg(np_from, m, mn, now);
                if rr == 2 {
                    let bl = rv_len;
                    vd_on_block(now, mem_sl(m, mn, rv_off, bl), bl);
                } else if rr == 3 {
                    vd_on_notar(now, m, mn);
                } else if rr == 4 {
                    vd_on_bf(now, m, mn);
                }
            } else if np_ch == 5 {
                vd_ch5 = wadd(vd_ch5, 1);
                if vd_verbose >= 2 {
                    put('K');
                    put(' ');
                    put_num(np_epoch);
                    put(' ');
                    vd_puthex(vd_key(np_from), 32);
                    put(' ');
                    vd_puthex(m, mn);
                    put(10);
                    flush();
                }
                if np_epoch == dk_epoch {
                    let rk = dk_on_msg(vd_key(np_from), m, mn);
                    if rk > 0 {
                        np_send(np_from, 5, dk_epoch, mem_sl(dk_reply_m(), 128, 0, rk), rk);
                    }
                }
            } else if np_ch == 6 && mn >= 2 && load8(m) == VD_ES_TAG && load8(m + 1) == 1 {
                vd_es_in(now, m, mn);
            } else if np_ch == 6 {
                vd_node_tx_in(m, mn);
            } else {
                vd_choth = wadd(vd_choth, 1);
            }
            vd_flush();
            vd_seed_drain(now);
            // BLS checks also run under steady traffic (one per four
            // messages), or a member flooding votes would starve them and
            // its bad partials would block certificate assembly unchecked
            vd_nmsg = wadd(vd_nmsg, 1);
            if (vd_nmsg & 3) == 0 {
                vq_check();
            }
            vd_lu_add(wadd(8, lch), wsub(sk_now_us(), uh));
        } else {
            vq_check();
        }
        let ur = sk_now_us();
        if cct_drain(now) > 0 {
            vd_flush();
        }
        if vd_epoch_tick(now) == 1 {
            vd_flush();
        }
        vd_deal_tick(now);
        vd_dial_tick(now);
        vd_alone_tick(now);
        // Start voting at the first finalization or verified certificate
        // (either gives the current view), or, after a restart that
        // restored the journal, once two timeouts passed without either:
        // the network may be stalled waiting for exactly this vote. Only
        // with a share for the epoch (else it follows as an observer).
        // Likewise in epoch 0 when no certificate came in two timeouts: a
        // devnet starting from genesis whose quorum needs tempolang
        // validators finalizes nothing until they vote.
        let gen0 = vd_epoch == 0 && vd_fin == 0 && sx_view[0] <= 1 && now >= wadd(start, wmul(2, tmo));
        if vd_hasshare == 1 && sx_passive[0] == 1 && vd_active_from == 0 && (vd_fin > vd_ep_fin || vd_cert_ok > 0 || gen0 || (vd_restored == 1 && now >= wadd(start, wmul(2, tmo)))) {
            sx_passive[0] = 0;
            sx_deadline[0] = wadd(now, tmo);
            vd_active_from = sx_view[0];
            na_eputs(bufaddr(vd_m_act), 32);
            na_enum(vd_active_from);
            na_eput(10);
            na_eflush();
        }
        rv_tick(now);
        vd_sync(now);
        vd_sr_tick(now);
        // blocks wanted that the store holds, at most RV_LOCAL_TICK per
        // turn: each one fed can want its parent from the store again (a
        // walk back while catching up), so the queue refills as it drains;
        // the rest wait for the next turn
        let nl = 0;
        while nl < RV_LOCAL_TICK fuel RV_LOCAL_TICK {
            if rv_local() == 0 {
                break;
            }
            let ll = rv_llen;
            vd_on_block(now, mem_sl(rv_lbufg(), RV_LBUFN, wsub(rv_lblk, rv_lbufg()), ll), ll);
            nl = nl + 1;
        }
        if now >= wadd(last_tick, 50) {
            last_tick = now;
            sx_on_timeout(now);
            vd_flush();
            vd_seed_drain(now);
        }
        if jpath != 0 && sx_jlen[0] > SX_JCAP / 2 {
            jr_compact();
        }
        vd_lu_add(19, wsub(sk_now_us(), ur));
        vd_lu_add(20, wsub(sk_now_us(), u0));
        let busy = wsub(sk_now_ms(), t_poll);
        if busy > vd_busy_max {
            vd_busy_max = busy;
        }
        if now >= wadd(last_stat, 10000) {
            last_stat = now;
            vd_stats();
        }
    }
    vd_stats();
    vd_snap_stop();
    flush();
    if vd_fin_mine == 0 {
        return 1;
    }
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
