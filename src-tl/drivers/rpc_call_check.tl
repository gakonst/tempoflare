// eth_call / eth_estimateGas check driver (lane rpc-call): drivers/node_follow.tl
// (the live follower, unchanged) plus "J <one-line JSON-RPC request>" lines
// between blocks, each answered on stdout as "rpc <JSON-RPC response>" from
// the state after the last imported block (node/rpc_call.tl). Methods:
// eth_call, eth_estimateGas (params [call object, block tag]; the tag is
// not read: the answer is at the latest block). Built by
// tests/node/rpc_call/run.sh: scripts/node-follow/build.sh's list with
// node/rpc_json.tl, node/rpc_err_stub.tl and node/rpc_call.tl before this file.
//
// Live follower driver (node lane). Built like drivers/node_import.tl (rt,
// hex, crypto, rlp, codec, tempo, sig, vectors, sighash, iface, hooks,
// tries, import.tl) plus sources.sh's FINS (FIN=1) and node/follow.tl, by
// scripts/node-follow/build.sh.
//
// Reads node/fetch.sh vector lines (C / B / T / F / A / S / R) as a stream
// from scripts/node-follow/fetch-live.sh, imports each block as soon as its
// R line arrives, keeps the parent between blocks (imp_advance), and prints
// one line per block:
//
//   blk <number> <hash> txs=<n> link=<ok|anchor|reorg:<depth>|gap:<missed>|orphan>
//       hdr=.. body=.. txroot=.. senders=.. exec=.. gas=.. rcpt=.. bloom=..
//       state=.. fin=.. code=<first failing stage or unavailable hook>
//       us=<import us> lag_ms=<now - block timestamp>
//
// each verdict ok / bad / na (not reached or the hook is a stub). A block
// whose parent hash is a recent block other than the last one (the fetcher
// re-sending from a common ancestor after a reorg) is linked to that block
// from the ring in node/follow.tl; a block past a hole re-anchors (gap).
// fin: the block's finalization certificate (a "Z <hex>" line before its R
// line, from consensus_getFinalization) verified by node/fin.tl: it must
// be a commonware simplex Finalization of this block's hash, in epoch
// number / epoch length (E line; 21600 on presto), with a round above the
// last verified one, and both BLS12-381 threshold signatures (the vote
// under TEMPO_FINALIZE, the VRF seed under TEMPO_SEED) must verify against
// the epoch's network identity. fin=ok: verified; bad: any of that fails;
// na: no certificate, or no identity known for its epoch (and, once the
// stream carries certificates, no descendant's proof either; see below).
// Finalized through a descendant: a commonware finalization finalizes every
// ancestor of its block, and tempo has no certificate of its own for a
// height finalized that way. Once a K or Z line came (fin mode), a block
// whose certificate is missing or unverifiable (no identity) is held:
// its blk line is not printed and it is not counted, up to PEND_MAX blocks
// (the oldest past that is given up: fin=na). A later block D whose own
// certificate verifies finalizes every held block when each block from the
// first held one to D linked to the one before it (link=ok, or reorg onto
// a block of that chain): the held lines print, with fin=desc, before D's
// (so blk lines keep their order), followed by
//   fin_proof first=<n> last=<n> n=<blocks> by=<D> result=ok
// The run is given up (its lines print with fin=na, and the fin_proof line
// says why) when a block does not link (anchor, gap, orphan, undecodable:
// result=unlinked), at EOF or a Q stop (eof / stop), and past PEND_MAX
// (cap). A reorg drops the held blocks it replaces (no blk line; counted
// fin_na; result=reorg). A bad certificate on D (fin=bad) finalizes
// nothing: the run stays held for a later certificate (result=bad_cert).
// A held boundary block's outcome is learned at once only when its
// identity is the current epoch's (a reshare); a new identity waits until
// the block is finalized through a descendant (fin_identity <n> deferred),
// so a later epoch's certificate finalizes earlier-epoch blocks only over
// the boundary block's chain and an identity already trusted. Snapshots
// are written only while nothing is held (one due meanwhile is written
// after the run is finalized).
// Identities: a "K <extra data hex>" line (scripts/node-follow/fetch-live.sh
// sends the outcome of the boundary block before the first block's epoch)
// and the extra data of every boundary block (the last of an epoch, whose
// OnchainDkgOutcome gives the next epoch's identity) once that block
// imported with its hash matching and fin not bad; on presto, tempo's
// mainnet network identity (from epoch 2042) when none is known. Each
// learned outcome prints
//   fin_identity <at block|0 for K> epoch=<e> kind=<new|reshare|full|bad>
// (reshare: same identity as epoch e - 1; full: a new one).
// Snapshots (node/snap.tl, full-state builds): "P <every> <path>" writes
// one after every block number divisible by every and at EOF (and, with
// Q's stop, the parent of the first bad block when that block committed
// nothing), atomically, while every block was all ok; "U <path>" loads one
// instead of the genesis, checks its state root (snapshot_root=ok|bad,
// exit 9 on bad) and links the next R line to its block.
// Every SUMMARY_EVERY blocks and at EOF a summary line gives the counts,
// blocks/s over wall time and the mean import time and lag, then fin_bad,
// fin_na, the mean and largest certificate verification time (fin_us_avg,
// fin_us_max; included in us=), fin_desc (finalized through a descendant)
// and fin_pend (held now), the payment lane classification of every
// executed tx (pay, nonpay, sys), the T15 boundary DKG outcomes compared
// (dkg_checked) and the epoch boundary blocks whose state root matched
// (boundary_ok: the CurrentCommittee system call wrote what the chain did).

const SUMMARY_EVERY = 100;
const PEND_MAX = 256;          // blocks held for a descendant's proof
const PEND_BYTES = 1048576;    // their blk lines

var clbl: [u8; 512] = "ok millis shared_gas general_gas extra gas_used gas_limit_max base_fee_missing difficulty nonce ommers_hash wd_root_missing blob_fields parent_hash number gas_limit_delta gas_limit_min base_fee excess_blob timestamp ommers_body tx_root wd_root tx_invalid gas_sum receipts_root bloom state_root sender system_tx subblock_tx genesis genesis_state incentive_gas dkg_outcome beneficiary tx_gas_limit ";
var ulbl: [u8; 128] = "x u_sender u_state u_exec u_trie u_state_root u_cap ";
var fw2: [u8; 128] = "pend desc fin_desc fin_pend fin_proof by result bad_cert unlinked cap eof stop deferred n ";
var fw: [u8; 512] = "blk txs link hdr body txroot senders exec gas rcpt bloom state code us lag_ms ok bad na reorg gap anchor orphan decode_fail summary blocks hash_ok linked executed gas_ok rcpt_ok bloom_ok state_ok all_ok reorgs gaps wall_ms blocks_per_s_x100 import_us_avg lag_ms_avg txs_total exec_with_txs first last fin fin_ok fin_bad fin_na fin_us_avg fin_us_max fin_identity epoch kind new reshare full genesis pay nonpay sys dkg_checked boundary_ok ";

var n_blocks: u64;
var n_hash_ok: u64;
var n_linked: u64;
var n_hdr_ok: u64;
var n_body_ok: u64;
var n_exec: u64;
var n_exec_tx: u64;
var n_gas_ok: u64;
var n_rcpt_ok: u64;
var n_bloom_ok: u64;
var n_state_ok: u64;
var n_reorg: u64;
var n_gap: u64;
var n_txs: u64;
var t_first: u64;
var t_last: u64;
var sum_us: u64;
var sum_lag: u64;
var b_first: u64;
var b_last: u64;
// Input scratch (global arrays in place of vectors.tl's arena pointers):
// the raw block, its expected hash, A/S/G line operands, the code or value
// bytes of A/S/W lines and a T line's tx hash (read and dropped).
const RC_PC = 1048576;
const RC_FIN = 4096;
const RC_KX = 65536;
var rc_raw: [u8; RAW_CAP];
var rc_bh: [u8; 64];
var rc_tmp: [u8; 64];
var rc_tx: [u8; 32];
var pa: [u8; 64];
var pb: [u8; 64];
var pc: [u8; RC_PC];
var fin: [u8; RC_FIN]; // certificate bytes
var fin_len: u64;
var have_fin: u64;
var epoch_len: u64;
var n_fin_ok: u64;
var n_fin_bad: u64;
var n_fin_na: u64;
var fin_us: u64;
var fin_us_max: u64;
var kx: [u8; RC_KX];   // K line extra data
var quiet: u64;        // Q line: print blk lines only for blocks not all ok
var stop_bad: u64;     // Q line: exit 7 after the first block not all ok
var sum_every: u64;    // blocks between summaries (Q line; SUMMARY_EVERY)
var have_b: u64;       // a B line came since the last R line
var g_extra: [u8; RC_KX]; // G line extra data
var g_bad: u64;        // block 0 failed its genesis checks
var n_genesis_ok: u64; // block 0 matched the chainspec genesis and its alloc root
var n_bnd_ok: u64;     // executed epoch boundary blocks (DKG check, CurrentCommittee call) with the state root matched
var snap_on: u64;      // P line: snapshots enabled
var snap_every: u64;   // P line: a snapshot after every block number divisible by it (0: at EOF only)
var snap_bad: u64;     // a block was not all ok: no more snapshots
var snap_last: u64;    // block of the last snapshot written or loaded
var fin_mode: u64;     // a K or Z line came: hold blocks without a verified certificate
@capacity(PEND_MAX, drop) var pend_n: u64;       // held blocks (a run, oldest first)
var pend_num: [u64; PEND_MAX];
var pend_off: [u64; PEND_MAX];   // its blk line in pend_buf
var pend_len: [u64; PEND_MAX];
var pend_vp: [u64; PEND_MAX];    // offset of its "pend" fin verdict in the line
var pend_show: [u64; PEND_MAX];  // print the line when finalized (not quiet-and-all-ok)
var pend_buf: [u8; PEND_BYTES];
var pend_used: u64;
var linebuf: [u8; OUT_CAP]; // the current block's blk line
var n_fin_desc: u64;
var snap_due: u64;     // a periodic snapshot fell due while blocks were held
var bnd_have: u64;     // a held boundary block's outcome, learned once it is finalized
var bnd_num: u64;
var bnd_len: u64;
var bnd_x: [u8; RC_KX];
var rep_unlink: u64;   // this block broke the held run's chain
var rep_drop_n: u64;   // held blocks a reorg dropped at this block
var rep_drop_first: u64;
var rep_drop_last: u64;

// The state root's verdict and the summary's all ok count, as types
// (docs/TYPESTATE.md): a block counts all ok only through fol_all_ok,
// which takes a RootOk that only fol_root_ok makes, from the error code
// imp_execute (or imp_genesis) gave the block, 0 when its state root was
// compared with the header's and did not match. n_all_ok is a unit only
// fol_all_ok makes, so a count written anywhere else is 115 and a verdict
// passed on unchecked is 116 (bugrev/allok_root_mismatch).
sealed RootOk = fol_root_ok;
unit AllOkN = fol_all_ok;
var n_all_ok: AllOkN;              // blocks counted all ok (fol_all_ok only)

// RootOk for a block that left imp_execute with error code e: 1 unless its
// state root was compared and did not match (state=bad); a root deferred
// to a covering check or unavailable (state=na) is not refuted here.
fn fol_root_ok(e: u64) -> RootOk {
    if e == ImpErr.StateRoot {
        return 0;
    }
    return 1;
}

// One more block all ok, its root verdict r checked.
fn fol_all_ok(r: RootOk) -> u64 {
    n_all_ok = wadd(n_all_ok, 1);
    return 0;
}

// Word k of clbl (which = 0), ulbl (1), fw (2) or fw2 (3). Past the
// table it reads ' ' (every word ends inside it).
fn wch(which: u64, i: u64) -> u64 {
    if which == 0 {
        if i >= 512 {
            return ' ';
        }
        return clbl[i];
    }
    if which == 1 {
        if i >= 128 {
            return ' ';
        }
        return ulbl[i];
    }
    if which == 3 {
        if i >= 128 {
            return ' ';
        }
        return fw2[i];
    }
    if i >= 512 {
        return ' ';
    }
    return fw[i];
}

fn put_word(which: u64, k: u64) -> u64 {
    let i = 0;
    while i < 512 && k > 0 fuel 512 {
        if wch(which, i) == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 512 && wch(which, i) != ' ' fuel 512 {
        put(wch(which, i));
        i = i + 1;
    }
    return 0;
}

fn w(k: u64) -> u64 {
    return put_word(2, k);
}

fn put_code(e: u64) -> u64 {
    if e > 100 && e < 107 {
        return put_word(1, e - 100);
    }
    if e >= E_COUNT {
        return put_num(e);
    }
    return put_word(0, e);
}

// " <word>=<verdict>": v 0 ok, 1 bad, 2 na.
fn verdict(k: u64, v: u64) -> u64 {
    put(' ');
    w(k);
    put('=');
    w(15 + v);
    return 0;
}

fn kv(k: u64, v: u64) -> u64 {
    put(' ');
    w(k);
    put('=');
    put_num(v);
    return 0;
}

fn w2(k: u64) -> u64 {
    return put_word(3, k);
}

fn kv2(k: u64, v: u64) -> u64 {
    put(' ');
    w2(k);
    put('=');
    put_num(v);
    return 0;
}

fn hex_digit(d: u64) -> u64 {
    if d < 10 {
        return '0' + d;
    }
    return 'a' + d - 10;
}

@span(a, 32) fn put_hash(a: u64) -> u64 {
    put('0');
    put('x');
    let i = 0;
    while i < 32 fuel 32 {
        let b = mem_ld8(a, 32, i);
        put(hex_digit(b / 16));
        put(hex_digit(b % 16));
        i = i + 1;
    }
    return 0;
}

fn summary() -> u64 {
    w(23);
    kv(24, n_blocks);
    kv(41, b_first);
    kv(42, b_last);
    kv(25, n_hash_ok);
    kv(26, n_linked);
    kv(27, n_exec);
    kv(40, n_exec_tx);
    kv(28, n_gas_ok);
    kv(29, n_rcpt_ok);
    kv(30, n_bloom_ok);
    kv(31, n_state_ok);
    kv(32, n_all_ok);
    kv(33, n_reorg);
    kv(34, n_gap);
    kv(39, n_txs);
    kv(44, n_fin_ok);
    let wall = wsub(t_last, t_first);
    kv(35, wall / 1000);
    if n_blocks > 1 && wall > 0 && t_last > t_first {
        kv(36, wmul(n_blocks - 1, 100000000) / wall);
    }
    if n_blocks > 0 {
        kv(37, sum_us / n_blocks);
        kv(38, sum_lag / n_blocks);
    }
    kv(45, n_fin_bad);
    kv(46, n_fin_na);
    let nfv = wadd(n_fin_ok, n_fin_bad);
    if nfv > 0 {
        kv(47, fin_us / nfv);
        kv(48, fin_us_max);
    }
    kv2(2, n_fin_desc);
    kv2(3, pend_n);
    kv(56, imp_lane_pay);
    kv(57, imp_lane_nonpay);
    kv(58, imp_lane_sys);
    kv(59, imp_dkg_checked);
    kv(60, n_bnd_ok);
    put('\n');
    flush();
    return 0;
}

fn b2v(c: u64) -> u64 {
    if c {
        return 1;
    }
    return 0;
}

// 0 ok, 1 bad, 2 no certificate (or no identity) for this block.
fn fin_check(num: u64) -> u64 {
    if have_fin == 0 {
        return 2;
    }
    let fl = fin_len;
    if fl > RC_FIN {
        return 1;               // never: get_hex wrote at most RC_FIN
    }
    let t0 = fol_now_us();
    let v = nfin_verify(bufaddr(fin), fl, bufaddr(imp_hash), num, epoch_len);
    let dt = wsub(fol_now_us(), t0);
    fin_us = wadd(fin_us, dt);
    if dt > fin_us_max {
        fin_us_max = dt;
    }
    return v;
}

// Learns the outcome at a..a+n; prints its fin_identity line.
@span(a, n) fn fin_learn(at: u64, a: u64, n: u64) -> u64 {
    let r = nfin_learn(a, n);
    w(49);
    put(' ');
    put_num(at);
    if r != 0 {
        kv(50, nfin_o_epoch);
    }
    put(' ');
    w(51);
    put('=');
    if r == 0 {
        w(16);
    } else {
        w(51 + r);
    }
    put('\n');
    return 0;
}

// Moves pend_buf[s..e] to the front, ascending (e <= PEND_BYTES).
fn pend_front(s: u64, e: u64) -> u64 {
    let j = s;
    while j < e && j >= s && j < PEND_BYTES fuel PEND_BYTES {
        pend_buf[j - s] = pend_buf[j];
        j = j + 1;
    }
    return 0;
}

// Held block k's blk line with its fin verdict as desc (desc 1) or na.
fn pend_put(k: u64, desc: u64) -> u64 {
    if k >= PEND_MAX {
        return 0;
    }
    let a = pend_off[k];
    let n = pend_len[k];
    let vp = pend_vp[k];
    if a > PEND_BYTES || n > PEND_BYTES - a || n > OUT_CAP || vp > n {
        rt_fatal(99);           // never: pend_add stored the line there
    }
    let i = 0;
    let j = a;
    while i < vp && i < OUT_CAP && j < PEND_BYTES fuel OUT_CAP {
        put(pend_buf[j]);
        i = i + 1;
        j = j + 1;
    }
    if desc == 1 {
        w2(1);
    } else {
        w(17);
    }
    i = vp + 4;
    j = a + i;
    while i < n && i < OUT_CAP && j < PEND_BYTES fuel OUT_CAP {
        put(pend_buf[j]);
        i = i + 1;
        j = j + 1;
    }
    return 0;
}

// "fin_proof first=.. last=.. n=.. by=.. result=<r>": r 0 ok, 100 + k the
// word fw k, else the word fw2 r.
fn proof_line(first: u64, last: u64, n: u64, by: u64, r: u64) -> u64 {
    w2(4);
    kv(41, first);
    kv(42, last);
    kv2(13, n);
    kv2(5, by);
    put(' ');
    w2(6);
    put('=');
    if r == 0 {
        w(15);
    } else if r >= 100 {
        w(r - 100);
    } else {
        w2(r);
    }
    put('\n');
    return 0;
}

// Releases the oldest m held blocks: finalized through block by's
// certificate (desc 1: fin=desc) or given up (fin=na) for reason r.
fn pend_release(m: u64, desc: u64, by: u64, r: u64) -> u64 {
    if m == 0 || m > pend_n {
        return 0;
    }
    let k = 0;
    while k < m fuel PEND_MAX {
        if desc == 1 {
            n_fin_desc = wadd(n_fin_desc, 1);
        } else {
            n_fin_na = wadd(n_fin_na, 1);
        }
        if pend_show[k] == 1 || desc == 0 {
            pend_put(k, desc);
        }
        k = k + 1;
    }
    let first = pend_num[0];
    let last = pend_num[m - 1];
    if bnd_have == 1 && bnd_num >= first && bnd_num <= last {
        if desc == 1 && bnd_len <= RC_KX {
            fin_learn(bnd_num, bufaddr(bnd_x), bnd_len);
        }
        bnd_have = 0;
    }
    proof_line(first, last, m, by, r);
    let rest = pend_n - m;
    if rest == 0 {
        pend_n = 0;
        pend_used = 0;
        return 0;
    }
    if m >= PEND_MAX {
        return 0;               // never: m < pend_n <= PEND_MAX
    }
    let base = pend_off[m];
    if base > pend_used {
        rt_fatal(99);           // never: offsets ascend below pend_used
    }
    pend_front(base, pend_used);
    pend_used = pend_used - base;
    let j = m;
    while j < pend_n && j >= m && j < PEND_MAX && j - m < PEND_MAX fuel PEND_MAX {
        k = j - m;
        pend_num[k] = pend_num[j];
        pend_off[k] = wsub(pend_off[j], base);
        pend_len[k] = pend_len[j];
        pend_vp[k] = pend_vp[j];
        pend_show[k] = pend_show[j];
        j = j + 1;
    }
    pend_n = rest;
    return 0;
}

// Holds block num, its blk line in linebuf[0..n] with the "pend" verdict at
// vp; the oldest held blocks are given up while there is no room.
fn pend_add(num: u64, n: u64, vp: u64, show: u64) -> u64 {
    if n > PEND_BYTES {
        rt_fatal(99);           // never: a blk line fits OUT_CAP
    }
    let room = PEND_BYTES - n;
    let g = 0;                  // each release frees the oldest held block
    while g < PEND_MAX && (pend_n == PEND_MAX || pend_used > room) fuel PEND_MAX {
        g = g + 1;
        pend_release(1, 0, num, 9);
    }
    if pend_n >= PEND_MAX {
        rt_fatal(99);           // never: releasing every held block makes room
    }
    pend_num[pend_n] = num;
    pend_off[pend_n] = pend_used;
    pend_len[pend_n] = n;
    pend_vp[pend_n] = vp;
    pend_show[pend_n] = show;
    let d = pend_used;
    if d > PEND_BYTES - n || n > OUT_CAP {
        rt_fatal(99);           // never: room was made above
    }
    let i = 0;
    let j = d;
    while i < n && i < OUT_CAP && j < PEND_BYTES fuel OUT_CAP {
        pend_buf[j] = linebuf[i];
        i = i + 1;
        j = j + 1;
    }
    pend_used = d + n;
    pend_n = pend_n + 1;
    return 0;
}

// A reorg replaced the blocks from num: forget the held ones among them.
fn pend_drop_from(num: u64) -> u64 {
    let k = 0;
    while k < pend_n && pend_num[k] < num fuel PEND_MAX {
        k = k + 1;
    }
    if k < pend_n {
        rep_drop_n = pend_n - k;
        rep_drop_first = pend_num[k];
        rep_drop_last = pend_num[pend_n - 1];
        n_fin_na = wadd(n_fin_na, rep_drop_n);
        pend_used = pend_off[k];
        pend_n = k;
    }
    if bnd_have == 1 && bnd_num >= num {
        bnd_have = 0;
    }
    return 0;
}

// 1 when the outcome at a..a+n in boundary block num is the next epoch's
// and keeps the current epoch's (trusted) identity: a reshare, safe to
// learn before the block is finalized.
@span(a, n) fn bnd_trusted(num: u64, a: u64, n: u64) -> u64 {
    if nfin_outcome(a, n) == 0 || epoch_len == 0 {
        return 0;
    }
    let e = num / epoch_len;
    if nfin_o_epoch != wadd(e, 1) {
        return 0;
    }
    let id = nfin_identity(e);
    if id == 0 {
        return 0;
    }
    return nfin_eq(nfin_id96(id), nfin_oid(a, n), 96);
}

// "blk <number> <hash>"
fn line_head(num: u64) -> u64 {
    w(0);
    put(' ');
    put_num(num);
    put(' ');
    put_hash(bufaddr(rc_bh));
    return 0;
}

fn do_block(num: u64, rawlen: u64) -> u64 {
    let t0 = fol_now_us();
    rep_unlink = 0;
    rep_drop_n = 0;
    if rawlen > RAW_CAP {
        px_exit(5);             // never: get_hex writes at most RAW_CAP
    }
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    let raw = bufaddr(rc_raw);
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, raw, rawlen);
    let rend = wadd(raw, rawlen);
    if have_b == 0 {
        // An R line alone: the number is the header's (the previous block's
        // + 1 when it does not decode) and the hash the sealed header's, so
        // hash_ok checks nothing; parent links still chain every block.
        num = wadd(imp_p_number, 1);
        if e == 0 && rd_end == rend {
            num = imp_u(fld(0, 0), I_NUMBER);
            imp_seal(0);
            mem_copy(bufaddr(rc_bh), bufaddr(imp_hash), 32);
        }
    }
    have_b = 0;
    if n_blocks == 0 {
        t_first = t0;
        b_first = num;
    }
    n_blocks = wadd(n_blocks, 1);
    b_last = num;
    if e != 0 || rd_end != rend {
        if pend_n > 0 {
            pend_release(pend_n, 0, num, 8);
        }
        line_head(num);
        put(' ');
        w(22);
        if cap_full != 0 {
            put(' ');
            put_code(ImpErr.UnavCap);
        }
        put('\n');
        imp_have_parent = 0;
        snap_bad = 1;
        t_last = fol_now_us();
        return 0;
    }
    let hdr = fld(0, 0);
    let inner = imp_inner(hdr);
    let ntx = pool_l(fld(0, B_TXS));
    n_txs = wadd(n_txs, ntx);
    imp_seal(0);
    let hash_ok = mem_eq(bufaddr(imp_hash), bufaddr(rc_bh), 32);
    n_hash_ok = wadd(n_hash_ok, hash_ok);
    if imp_u(hdr, I_NUMBER) == 0 {
        // Block 0: checked against the chainspec genesis (G line) and the
        // root of its alloc (A/S lines after B 0), as drivers/node_import.tl.
        if pend_n > 0 {
            pend_release(pend_n, 0, num, 8);
        }
        line_head(num);
        kv(1, ntx);
        put(' ');
        w(55);
        put('=');
        e = imp_genesis(0);
        if e == 0 && hash_ok == 1 {
            w(15);
            n_genesis_ok = wadd(n_genesis_ok, imp_genesis_root_ok);
            let gk = fol_root_ok(e);
            if gk != 0 {
                fol_all_ok(gk);
            }
            imp_advance(0);
            fol_ring_save();
        } else {
            w(16);
            put(' ');
            w(12);
            put('=');
            put_code(e);
            g_bad = 1;
            snap_bad = 1;
        }
        put('\n');
        t_last = fol_now_us();
        return 0;
    }
    // The verdicts are worked out first and the blk line printed whole at
    // the end (debug output of the stages comes before it), so a held
    // block's line is in out[] in one piece.
    // Link: the last block, a recent one (reorg), or none (anchor / gap);
    // lk is its word, larg the reorg depth or the blocks missed.
    let pf = fld(inner, I_PARENT);
    let par32 = 0;              // the parent hash field holds 32 bytes
    if pool_l(pf) == 32 {
        par32 = 1;
    }
    let linked = 0;
    let anchored = 0;
    let lk = 21;
    let larg = 0;
    if imp_have_parent == 0 {
        lk = 20;
        anchored = 1;
        rep_unlink = 1;
    } else if num == wadd(imp_p_number, 1) && par32 == 1 && mem_eq(pool_span(pf, 32), imp_p_hash_m(), 32) == 1 {
        lk = 15;
        linked = 1;
    } else if num > 0 && num <= imp_p_number && par32 == 1 && fol_ring_has(num - 1, pool_span(pf, 32)) == 1 {
        lk = 18;
        larg = wsub(wadd(imp_p_number, 1), num);
        n_reorg = wadd(n_reorg, 1);
        pend_drop_from(num);
        fol_ring_drop_above(wsub(num, 1), imp_p_number);
        fol_ring_restore(wsub(num, 1));
        linked = 1;
    } else if num > wadd(imp_p_number, 1) {
        lk = 19;
        larg = wsub(wsub(num, imp_p_number), 1);
        n_gap = wadd(n_gap, 1);
        imp_have_parent = 0;
        anchored = 1;
        rep_unlink = 1;
    } else {
        imp_have_parent = 0;
        rep_unlink = 1;
    }
    e = imp_header_alone(hdr);
    if e == 0 && linked == 1 {
        e = imp_header_parent(hdr);
    }
    let first = e;
    if e == 0 {
        n_hdr_ok = wadd(n_hdr_ok, 1);
        n_linked = wadd(n_linked, linked);
    }
    let hdr_v = b2v(e != 0);
    e = imp_body(0);
    if first == 0 {
        first = e;
    }
    if e == 0 {
        n_body_ok = wadd(n_body_ok, 1);
    }
    let body_v = b2v(e != 0);
    let txr_v = 2 - 2 * imp_tx_root_checked;
    e = imp_execute(0);
    let r = imp_exec_reached;
    let send_v = 2;
    if r >= 1 {
        send_v = 0;
    }
    let exec_v = 2;
    if r >= 2 {
        exec_v = 0;
        n_exec = wadd(n_exec, 1);
        if ntx > 0 {
            n_exec_tx = wadd(n_exec_tx, 1);
        }
    }
    let v = 2;
    if r >= 2 {
        v = 1;
        if imp_gas_sum == imp_u(hdr, I_GAS_USED) {
            v = 0;
            n_gas_ok = wadd(n_gas_ok, 1);
        }
    }
    let gas_v = v;
    v = 2;
    if e == ImpErr.ReceiptsRoot {
        v = 1;
    } else if e == 0 || e == ImpErr.Bloom || e == ImpErr.StateRoot || e == ImpErr.UnavStateRoot {
        v = 0;
        n_rcpt_ok = wadd(n_rcpt_ok, 1);
    }
    let rcpt_v = v;
    // Bloom: accumulated over every executed tx, compared here so it is
    // known even when an earlier check failed.
    v = 2;
    if r >= 2 {
        v = 1;
        let bf = fld(inner, I_BLOOM);
        if pool_l(bf) == 256 && mem_eq(imp_bloom_m(), pool_span(bf, 256), 256) == 1 {
            v = 0;
            n_bloom_ok = wadd(n_bloom_ok, 1);
        }
    }
    let bloom_v = v;
    v = 2;
    if e == 0 {
        v = 0;
        n_state_ok = wadd(n_state_ok, 1);
        let bel = epoch_len;
        if bel == 0 {
            bel = 21600;
        }
        if wadd(num, 1) % bel == 0 {
            n_bnd_ok = wadd(n_bnd_ok, 1);
        }
    } else if e == ImpErr.StateRoot {
        v = 1;
    }
    let state_v = v;
    let fs0 = nfin_seen;
    let fe0 = nfin_r_epoch;
    let fv0 = nfin_r_view;
    v = fin_check(num);
    // held: no verified certificate yet, in fin mode (a descendant's may
    // finalize it); its verdict is the placeholder "pend" until released
    let held = 0;
    if fin_mode == 1 && v == 2 && hash_ok == 1 {
        held = 1;
    }
    if v == 0 {
        n_fin_ok = wadd(n_fin_ok, 1);
    } else if v == 1 {
        n_fin_bad = wadd(n_fin_bad, 1);
    } else if held == 0 {
        n_fin_na = wadd(n_fin_na, 1);
    }
    let fin_v = v;
    // all ok: every check that ran passed; a state root compared with
    // the header's that did not match (state=bad) is not ok, one deferred
    // to a later covering check or unavailable (state=na) still counts
    let rk = fol_root_ok(e);
    if gas_v == 0 && rcpt_v == 0 && bloom_v == 0 && first == 0 && hash_ok == 1 && linked + anchored > 0 {
        if rk != 0 {
            fol_all_ok(rk);
        }
    }
    if first == 0 {
        first = e;
    }
    // Same commit / abort rule as drivers/node_import.tl.
    let committed = 0;
    if e == 0 || e == ImpErr.UnavStateRoot {
        state_commit();
        committed = 1;
    } else if e > 100 && e < 107 {
        e = e;
    } else {
        state_abort();
    }
    imp_advance(0);
    fol_ring_save();
    let t1 = fol_now_us();
    t_last = t1;
    sum_us = wadd(sum_us, wsub(t1, t0));
    let bms = imp_ms(hdr);
    let lag = 0;
    if t1 / 1000 > bms {
        lag = wsub(t1 / 1000, bms);
    }
    sum_lag = wadd(sum_lag, lag);
    if n_out + 4096 > OUT_CAP {
        // room for the whole line
        flush();
    }
    let lmark = n_out;
    line_head(num);
    kv(1, ntx);
    put(' ');
    w(2);
    put('=');
    w(lk);
    if lk == 18 || lk == 19 {
        put(':');
        put_num(larg);
    }
    verdict(3, hdr_v);
    verdict(4, body_v);
    verdict(5, txr_v);
    verdict(6, send_v);
    verdict(7, exec_v);
    verdict(8, gas_v);
    verdict(9, rcpt_v);
    verdict(10, bloom_v);
    verdict(11, state_v);
    let vpos = 0;
    if held == 1 {
        put(' ');
        w(43);
        put('=');
        vpos = wsub(n_out, lmark);
        w2(0);
    } else {
        verdict(43, fin_v);
    }
    put(' ');
    w(12);
    put('=');
    put_code(first);
    kv(13, wsub(t1, t0));
    kv(14, lag);
    put('\n');
    let all_ok = gas_v == 0 && rcpt_v == 0 && bloom_v == 0 && first == 0 && hash_ok == 1 && linked + anchored > 0 && fin_v != 1;
    // The line (out[lmark..n_out]) waits in linebuf while the held run is
    // dealt with, so the lines of older blocks come first: the run given up
    // when this block broke its chain, the blocks a reorg replaced dropped,
    // or the run finalized by this block's certificate. Then this block's
    // line, or the block held until it is proven.
    let no = n_out;
    let ln = 0;
    if no >= lmark {
        ln = no - lmark;
    }
    let j = lmark;
    while j < no && j >= lmark && j < OUT_CAP && j - lmark < OUT_CAP fuel OUT_CAP {
        linebuf[j - lmark] = out[j];
        j = j + 1;
    }
    n_out = lmark;
    if rep_unlink == 1 && pend_n > 0 {
        pend_release(pend_n, 0, num, 8);
    }
    if rep_drop_n > 0 {
        proof_line(rep_drop_first, rep_drop_last, rep_drop_n, num, 118);
    }
    if fin_v == 0 && pend_n > 0 {
        pend_release(pend_n, 1, num, 0);
    } else if fin_v == 1 && pend_n > 0 {
        proof_line(pend_num[0], pend_num[pend_n - 1], pend_n, num, 7);
    }
    let pend_before = pend_n;
    if held == 1 {
        let show = 1;
        if quiet == 1 && all_ok {
            show = 0;
        }
        pend_add(num, ln, vpos, show);
    } else if quiet == 0 || all_ok == 0 {
        let i = 0;
        while i < ln && i < OUT_CAP fuel OUT_CAP {
            put(linebuf[i]);
            i = i + 1;
        }
    }
    if all_ok == 0 && snap_on == 1 && snap_bad == 0 && stop_bad == 1 && committed == 0 && linked == 1 && snap_last != wsub(num, 1) && pend_before == 0 {
        // The block changed no committed state: snapshot its parent (from
        // the ring, the fin round as before its certificate), where a
        // replay resumes once the block imports after a fix.
        fol_ring_restore(wsub(num, 1));
        nfin_seen = fs0;
        nfin_r_epoch = fe0;
        nfin_r_view = fv0;
        snap_write(epoch_len);
        snap_last = wsub(num, 1);
    }
    if all_ok == 0 {
        snap_bad = 1;
    }
    if stop_bad == 1 && all_ok == 0 {
        if pend_n > 0 {
            pend_release(pend_n, 0, num, 11);
        }
        summary();
        px_exit(7);
    }
    if all_ok && snap_on == 1 && snap_bad == 0 && snap_every != 0 && num % snap_every == 0 {
        if pend_n == 0 {
            snap_write(epoch_len);
            snap_last = num;
        } else {
            snap_due = 1;
        }
    } else if snap_due == 1 && all_ok && pend_n == 0 && snap_on == 1 && snap_bad == 0 {
        snap_write(epoch_len);
        snap_last = num;
        snap_due = 0;
    }
    if epoch_len != 0 && wadd(num, 1) % epoch_len == 0 && hash_ok == 1 && fin_v != 1 {
        // the next epoch's identity: from a finalized boundary block, or a
        // held one that keeps the current identity; a held one with a new
        // identity waits for its proof (pend_release)
        let ex = fld(inner, I_EXTRA);
        let exl = pool_l(ex);
        let exa = pool_span(ex, exl);
        if fin_v == 0 || fin_mode == 0 || (held == 1 && bnd_trusted(num, exa, exl) == 1) {
            fin_learn(num, exa, exl);
        } else if held == 1 && exl <= RC_KX {
            bnd_have = 1;
            bnd_num = num;
            bnd_len = exl;
            let j = 0;
            while j < exl fuel RC_KX {
                bnd_x[j] = mem_ld8(exa, exl, j);
                j = j + 1;
            }
            w(49);
            put(' ');
            put_num(num);
            put(' ');
            w2(12);
            put('\n');
        }
    }
    if sum_every != 0 && n_blocks % sum_every == 0 {
        summary();
    }
    return 0;
}

// ---- J lines ----------------------------------------------------------------
var jk_method: [u8; 8] = "method";
var jk_params: [u8; 8] = "params";
var jk_id: [u8; 8] = "id";
var jk_jsonrpc: [u8; 8] = "jsonrpc";
var jk_v2: [u8; 8] = "2.0";
var jk_result: [u8; 8] = "result";
var jk_error: [u8; 8] = "error";
var jm_call: [u8; 16] = "eth_call";
var jm_est: [u8; 16] = "eth_estimateGas";
var jm_nf: [u8; 24] = "method not found";
var jm_bad: [u8; 24] = "invalid params";
var j_null: [u8; 8] = "null";
var n_rpc: u64;

// rq_get's value (rq_voff, rq_vn) inside a[0..n] as a span of m bytes;
// halts when it is not inside (never: rq_get found it there).
@span(a, n, return, m) fn rcj_val(a: u64, n: u64, m: u64) -> u64 {
    return mem_sl(a, n, rq_voff, m);
}

// The params of the request a[0..n] for method m (1 eth_call, 2
// eth_estimateGas): the call's answer (0) or 1 with the error set.
@span(a, n) fn rcj_params(a: u64, n: u64, m: u64) -> u64 {
    if rq_get(a, n, jk_params) == 0 {
        rpc_fail(1, 32602, jm_bad, 24);
        return 1;
    }
    let pn = rq_vn;
    let pp = rcj_val(a, n, pn);
    let ne = rq_elems(pp, pn);
    if ne == 4294967295 || ne < 1 {
        rpc_fail(1, 32602, jm_bad, 24);
        return 1;
    }
    // serde error columns count from the byte after the params' '['
    rpc_req_base = wadd(pp, 1);
    let e0 = rq_eo[0];
    let n0 = rq_en[0];
    if e0 < pp {
        rt_fatal(99);           // never: the element lies in the params
    }
    let ev = mem_sl(pp, pn, e0 - pp, n0);
    if m == 1 {
        return rpc_eth_call(ev, n0);
    }
    return rpc_eth_estimate(ev, n0);
}

fn j_line() -> u64 {
    let len = in_len;
    let s = ip;
    if len > IN_CAP || s > len {
        px_exit(4);             // never: fol_line keeps ip <= in_len <= IN_CAP
    }
    let p = s;
    while p < len && inb[p] != '\n' fuel IN_CAP {
        p = p + 1;
    }
    ip = p;
    let n = wsub(p, s);
    let a = mem_sl(bufaddr(inb), IN_CAP, s, n);
    rpc_req_base = 0;
    rj_init();
    rpc_e_clear();
    rj_obj();
    rj_key(jk_jsonrpc);
    rj_strz(jk_v2);
    rj_key(jk_id);
    if rq_get(a, n, jk_id) == 1 && rq_vn <= 167772160 {
        let vn = rq_vn;
        rj_json(rcj_val(a, n, vn), vn);
    } else {
        rj_json(j_null, 4);
    }
    let n0 = rj_n;
    rj_key(jk_result);
    let r = 1;
    let m = 0;
    if rq_get(a, n, jk_method) == 1 && rq_vn <= 268435456 {
        let vn = rq_vn;
        let mv = rcj_val(a, n, vn);
        if rq_is_str(mv, vn, jm_call) == 1 {
            m = 1;
        } else if rq_is_str(mv, vn, jm_est) == 1 {
            m = 2;
        }
    }
    if m == 0 {
        rpc_fail(1, 32601, jm_nf, 24);
    } else {
        r = rcj_params(a, n, m);
    }
    if r != 0 {
        rj_n = n0;
        rj_need = 1;
        rj_afterkey = 0;
        rj_key(jk_error);
        rpc_e_write();
    }
    rj_end_obj();
    put('r');
    put('p');
    put('c');
    put(' ');
    let rn = rj_n;
    if rn > RJ_CAP {
        rt_fatal(99);           // never: rj_b keeps rj_n below RJ_CAP
    }
    let rb = rj_mem();
    let i = 0;
    while i < rn fuel 268435456 {
        put(mem_ld8(rb, RJ_CAP, i));
        i = i + 1;
    }
    put(10);
    flush();
    n_rpc = wadd(n_rpc, 1);
    return 0;
}

fn main() -> u64 {
    hash_use_jit();                  // crypto/hash_jit.tl: generated keccak and sha256
    tempo_schemas();
    sum_every = SUMMARY_EVERY;
    nfin_init();
    nfin_chain = 4217;
    epoch_len = 21600;
    if_epoch_len = epoch_len;
    fol_init();
    let chain = 4217;
    let inited = 0;
    let num = 0;
    let nt = 0;
    let it = 0;
    while it < 1000000000 fuel 1000000000 {
        it = it + 1;
        if fol_line() == 0 {
            break;
        }
        let tag = get_tag();
        if tag == 'V' {
            // V <fork ordinal> <activation timestamp | n>: the chain spec
            if imp_v_line() != 0 {
                px_exit(41);
            }
        } else if tag == 'C' {
            chain = get_dec();
            nfin_chain = chain;
        } else if tag == 'B' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            num = get_dec();
            get_hex(bufaddr(rc_bh), 64);
            get_dec();
            nt = 0;
            have_fin = 0;
            have_b = 1;
            prestate_reset();
            if num == 0 {
                imp_genesis_reset();
            }
        } else if tag == 'T' {
            if nt >= MAX_TX {
                px_exit(6);
            }
            get_hex(bufaddr(rc_tx), 32);
            nt = nt + 1;
        } else if tag == 'A' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            let pnonce = get_dec();
            let cl = get_hex(bufaddr(pc), RC_PC);
            if cl > RC_PC {
                px_exit(5);          // get_hex writes at most its cap
            }
            prestate_account(bufaddr(pa), bufaddr(pb), pnonce, bufaddr(pc), cl);
            if num == 0 {
                imp_genesis_account(bufaddr(pa), bufaddr(pb), pnonce, bufaddr(pc), cl);
            }
        } else if tag == 'S' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(pc), RC_PC);
            prestate_slot(bufaddr(pa), bufaddr(pb), bufaddr(pc));
            if num == 0 {
                imp_genesis_slot(bufaddr(pa), bufaddr(pb), bufaddr(pc));
            }
        } else if tag == 'W' {
            let wl = get_hex(bufaddr(pc), RC_PC);
            witness_node(bufaddr(pc), wl);
        } else if tag == 'F' {
            get_hex(bufaddr(rc_tmp), 64);
        } else if tag == 'G' {
            // G <nonce> <timestamp> <gas limit> <base fee> <extra> <mix> <coinbase>
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            get_hex(bufaddr(pa), 64);
            let gts = get_dec();
            let ggl = get_dec();
            let gbf = get_dec();
            let gxl = get_hex(bufaddr(g_extra), RC_KX);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(rc_tmp), 64);
            imp_genesis_header(bufaddr(pa), gts, ggl, gbf, bufaddr(g_extra), gxl, bufaddr(pb), bufaddr(rc_tmp));
        } else if tag == 'Q' {
            // Q <summary every> <stop at the first bad block: 0|1>: replay
            // mode, a blk line only for a block that is not all ok, no TXG lines.
            quiet = 1;
            if_txquiet = 1;
            sum_every = get_dec();
            if sum_every == 0 {
                sum_every = SUMMARY_EVERY;
            }
            stop_bad = get_dec();
        } else if tag == 'L' {
            // L: live (after a replay): one blk line per block again,
            // a summary every SUMMARY_EVERY blocks.
            quiet = 0;
            sum_every = SUMMARY_EVERY;
        } else if tag == 'R' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            let n = get_hex(bufaddr(rc_raw), RAW_CAP);
            if have_b == 0 {
                // no B line: what B does for the prestate and certificate
                prestate_reset();
            }
            do_block(num, n);
            flush();
        } else if tag == 'P' {
            // P <every> <path>: write snapshots (node/snap.tl) to path after
            // every block number divisible by every (0: none) and at EOF,
            // while every block so far was all ok.
            snap_every = get_dec();
            snap_get_path(0);
            snap_on = 1;
        } else if tag == 'U' {
            // U <path>: resume from a snapshot instead of the genesis (no
            // G / block 0 lines); its state root must match its header
            // (snapshot_root=ok) or the run stops (exit 9). The next R line
            // is the snapshot block's child.
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            snap_get_path(1);
            if snap_load() != 0 {
                px_exit(9);
            }
            if sn_epoch_len != 0 {
                epoch_len = sn_epoch_len;
                if_epoch_len = epoch_len;
            }
            snap_last = imp_p_number;
            fol_ring_save();
        } else if tag == 'Z' {
            fin_len = get_hex(bufaddr(fin), RC_FIN);
            have_fin = 1;
            fin_mode = 1;
        } else if tag == 'K' {
            fin_mode = 1;
            let kl = get_hex(bufaddr(kx), RC_KX);
            if kl > RC_KX {
                px_exit(5);          // get_hex writes at most its cap
            }
            fin_learn(0, bufaddr(kx), kl);
        } else if tag == 'E' {
            epoch_len = get_dec();
            // a chain whose epoch length is given (scripts/mixnet's
            // devnets) gets tempo's CurrentCommittee boundary system call
            // (exec's na_committee, from if_epoch_len)
            imp_epoch_len = epoch_len;
            if_epoch_len = epoch_len;
        } else if tag == 'J' {
            j_line();
        } else if tag == '#' {
            skip_line();
        } else {
            px_exit(4);
        }
    }
    // blocks still held at EOF were never proven: given up, and the state
    // past the last proven block is not snapshotted
    let held_eof = pend_n;
    if pend_n > 0 {
        pend_release(pend_n, 0, b_last, 10);
    }
    if snap_on == 1 && snap_bad == 0 && imp_have_parent == 1 && snap_last != imp_p_number && held_eof == 0 {
        snap_write(epoch_len);
    }
    summary();
    return 0;
}
