// Catch-up benchmark (tests/node/sync_bench/run.sh): a node behind the
// chain fetches the finalized blocks it lacks from tl peers over loopback
// TCP (net/peers.tl, net/resolver.tl on channel 4) and applies them on the
// full state (node/voter.tl), as the full-state validator does.
//
//   sync_bench MODE DELAY_MS PEERS LIMIT DIR [BAD] < node input
// The node input (node/genesis.sh's format: genesis alloc, R <block 0>,
// then B/R lines of blocks 1..N) gives the chain. Each block gets a
// finalization (view h, parent view h - 1) signed with a test key at
// threshold 1 (consensus/sign.tl; its key is the identity cwv_cert checks
// against), and the blocks with their finalizations go into a block store
// at DIR/sync-bench.blocks. PEERS forked peers dial the node and answer its
// channel-4 requests from that store (rv_answer), each answer DELAY_MS
// after the request (the round trip of a remote peer); LIMIT > 0 drops
// answers past LIMIT per second per peer (burst LIMIT), as Tempo's marshal
// channel quota does; peer BAD (1..PEERS) corrupts the finalizations it
// serves at heights 5 and 7 mod 10 (sb_corrupt). The node, anchored at genesis and given nothing
// else, catches up to block N:
//   MODE 0  the walk: Block(digest of N), then each missing parent in turn
//           (val_glue's vg_want_missing), the finalization of N checked,
//           then every block committed
//   MODE 1  the window: Finalized{h} for the next heights (rv_sy_*), runs
//           of held heights' finalizations checked as one batch
//           (cwv_batch_*, payload) and their blocks committed in height
//           order, as sx_validator's vd_sync
//   MODE 2  the window, only each run's top finalization BLS-checked, the
//           others deferred (rv_sy_done_anc) and checked as batches while
//           no run is ready and after the last block (dv_*), as
//           sx_validator's vd_sync and vd_dv_tick
// GAP 1 or 2 (MODE 2): the peers' store holds no finalization for the
// heights of sb_gap, as for a block finalized only as an ancestor of a
// later finalized one: every peer answers Finalized{h} there with Error,
// and the node must fetch those blocks by digest (the parent hash of the
// block above, net/resolver.tl's gap fill) and commit them under the run's
// checked top finalization (rv_sy_trim, as sx_validator's vd_sync). With
// GAP 1 peer BAD corrupts every finalization it serves, so a run's top
// fails above a gap block (rv_sy_fail_at asks the top again; failing the
// base kept the bad top held and stalled 2 of 3 runs); with GAP 2 it
// corrupts the blocks it serves by digest instead; with GAP 3 it adds a
// transaction to every block it serves (by digest or with its
// finalization), keeping the header, so the digest: the resolver refuses
// each such answer on arrival (rv_body_ok: the transactions root) and asks
// another peer, so none reaches execution.
// Prints "sync_bench mode M peers P delay D limit L blocks N ms T bps B
// bls_us U exec_us E req R tmo T err E bad B batches K batchfail F dv_ok
// dv_bad dv_us gap G body_bad Y" (G: gap blocks fetched, Y: answers
// refused for a body that does not match its header) and exits 0 when the
// tip is block N.

// Checked: the block, digest, finalization and scratch buffers are global
// arrays (sliced with mem_sl); the node input's buffers are rt_alloc spans
// kept in locals. The node listens at a free port it probes for, and the
// block stores start from files tests/node/sync_bench/run.sh removes before
// each run.

var sb_ns: [u8; 8] = "tl-rv";
var sb_tns: [u8; 8] = "TEMPO";
var sb_ext: [u8; 32] = "/sync-bench.blocks";
var sb_ext2: [u8; 32] = "/sync-bench-node.blocks";
var sb_m: [u8; 160] = "sync_bench mode peers delay limit blocks ms bps bls_us exec_us req tmo err bad batches batchfail dv_ok dv_bad dv_us gap body_bad ";
var sb_m_sign: [u8; 32] = "sync_bench: signing ms ";
var sb_tsb: [u8; 16];
const SB_MAXB = 4096;
const SB_DIGN = 131072;        // 32 * SB_MAXB
const SB_BBUFN = 67108864;
const SB_CERTN = 1048576;      // 256 * SB_MAXB
var sb_boff: [u64; SB_MAXB];
var sb_blen: [u64; SB_MAXB];
var sb_bdig: [u8; SB_DIGN];    // block h's digest at 32 * h
var sb_bbuf: [u8; SB_BBUFN];   // the blocks' bytes, block h at sb_boff[h]
var sb_cert: [u8; SB_CERTN];   // block h's finalization (tagged) at 256 * h
var sb_clen: [u64; SB_MAXB];
@range(4095) var sb_n: u64;
var sb_ident: [u8; 96];
var sb_bls_us: u64;
var sb_exec_us: u64;
var sb_gapmode: u64;


// Block h's digest, its finalization slot.
@span(return, 32) @pre(h < SB_MAXB) fn sb_dig(h: u64) -> u64 {
    return mem_sl(bufaddr(sb_bdig), SB_DIGN, 32 * h, 32);
}
@span(return, 256) @pre(h < SB_MAXB) fn sb_cp(h: u64) -> u64 {
    return mem_sl(bufaddr(sb_cert), SB_CERTN, 256 * h, 256);
}

// The heights without a finalization in GAP mode (below the tip N): every
// tenth from 3, a run of five (41..45), both edges of the 64-height
// window (64, 127 and 128) and the one under the tip.
fn sb_gap(h: u64) -> u64 {
    let n = sb_n;
    if sb_gapmode == 0 || h == 0 || h >= n {
        return 0;
    }
    if h % 10 == 3 || (h >= 41 && h <= 45) || h == 64 || h == 127 || h == 128 || h + 1 == n {
        return 1;
    }
    return 0;
}

// a * b, halting where the old * trapped.
fn sb_mul(a: u64, b: u64) -> u64 {
    if a != 0 && b > 18446744073709551615 / a {
        rt_fatal(70);
        return 0;
    }
    return wmul(a, b);
}

// Listens on 127.0.0.1 (np_lfd) at the first free port from one the clock
// picks in 20000..49999, the port the forked peers dial; halts when none is.
fn sb_listen() -> u64 {
    let p = sb_us() % 30000;
    let i = 0;
    while i < 30000 fuel 30000 {
        let port = 20000 + (p + i) % 30000;
        np_lfd = sk_listen(2130706433, port);
        if np_lfd != U64_ALL {
            return port;
        }
        i = i + 1;
    }
    rt_fatal(70);
    return 0;
}

fn sb_us() -> u64 {
    syscall6(228, 1, bufaddr(sb_tsb), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(sb_tsb)), 1000000), load64(bufaddr(sb_tsb) + 8) / 1000);
}

// The decimal digits at p; halts where the old v * 10 + c - 48 overflowed
// or its loop (fuel 20) ran out.
@span(p, 4097) fn sb_num(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 21 fuel 21 {
        let c = load8(p + i);
        if c < 48 || c > 57 {
            break;
        }
        if i == 20 || v > 1844674407370955161 {
            rt_fatal(70);
            return 0;
        }
        let t = v * 10;
        let u = wadd(t, c);
        if u < t {
            rt_fatal(70);
            return 0;
        }
        v = wsub(u, 48);
        i = i + 1;
    }
    return v;
}

// " word v": word k of sb_m and v.
fn sb_kv(k: u64, v: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 160 fuel 160 {
        if sb_m[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    put(' ');
    while i < 160 && sb_m[i] != ' ' fuel 160 {
        put(sb_m[i]);
        i = i + 1;
    }
    if i >= 160 {
        rt_fatal(70);
        return 0;
    }
    put(' ');
    put_num(v);
    return 0;
}

@span(dst, 32) fn sb_key(dst: u64, seed: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(dst + i, wadd(wmul(seed, 59), i * 11 + 5) & 255);
        i = i + 1;
    }
    return 0;
}

// dir || ext, NUL-terminated (the file unlinked).
@span(dir, 4097, ext, 32) @pre(dl <= 4096) fn sb_path(dir: u64, dl: u64, ext: u64) -> u64 {
    let n = 0;
    while n < 32 && load8(ext + n) != 0 fuel 32 {
        n = n + 1;
    }
    if n >= 32 {
        rt_fatal(70);
        return 0;
    }
    let en = n;
    let pn = dl + en + 1;
    let p = rt_alloc(pn);
    rv_cpy(mem_sl(p, pn, 0, dl), mem_sl(dir, 4097, 0, dl), dl);
    rv_cpy(mem_sl(p, pn, dl, en), mem_sl(ext, 32, 0, en), en);
    store8(mem_sl(p, pn, dl + en, 1), 0);
    return p;
}

// The node input: anchor at block 0, keep blocks 1..N.
fn sb_load() -> u64 {
    tempo_schemas();
    let rw = rt_alloc(RAW_CAP);
    raw = rw;
    let bhp = rt_alloc(64);
    bh = bhp;
    tmp = rt_alloc(64);
    let pa = rt_alloc(64);
    let pb = rt_alloc(64);
    let pc = rt_alloc(1048576);
    pr_init();
    read_in();
    let chain = 4217;
    let inited = 0;
    let num = 0;
    let anch = 0;
    let off = 0;
    let it = 0;
    while it <= 100000000 fuel 100000001 {
        if it == 100000000 {
            // the old loop's fuel ran out
            rt_fatal(70);
            return 0;
        }
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'C' {
            chain = get_dec();
        } else if tag == 'V' {
            // the genesis chainspec's fork lines (node/genesis.sh): dropping
            // them ran the chain id's built-in schedule (ba7b200d's class)
            if imp_v_line() != 0 {
                exit(41);
            }
        } else if tag == 'B' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                vt_init();
                inited = 1;
            }
            num = get_dec();
            get_hex(bhp, 64);
            get_dec();
            prestate_reset();
        } else if tag == 'A' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            let pnonce = get_dec();
            let cl = get_hex(pc, 1048576);
            if cl > 1048576 {
                // get_hex stores at most its cap
                rt_fatal(70);
                return 0;
            }
            prestate_account(pa, pb, pnonce, pc, cl);
        } else if tag == 'S' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            get_hex(pc, 1048576);
            prestate_slot(pa, pb, pc);
        } else if tag == 'R' {
            let n = get_hex(rw, RAW_CAP);
            if anch == 0 {
                if num != 0 || vt_anchor(rw, n) != 0 {
                    exit(60);
                }
                anch = 1;
            } else if num == sb_n + 1 && num < SB_MAXB && n < SB_BBUFN && off < SB_BBUFN - n {
                sb_n = num;
                sb_boff[num] = off;
                sb_blen[num] = n;
                rv_cpy(mem_sl(bufaddr(sb_bbuf), SB_BBUFN, off, n), mem_sl(rw, RAW_CAP, 0, n), n);
                mem_copy(sb_dig(num), bhp, 32);
                off = off + n;
            }
        } else {
            skip_line();
        }
    }
    prestate_reset();
    return anch;
}

// Finalizations of blocks 1..N under the test key; 1 when the first checks.
fn sb_sign() -> u64 {
    cw_init();
    cwv_init(bufaddr(sb_tns), 5);
    let sk = rt_alloc(32);
    let i = 0;
    while i < 32 fuel 32 {
        store8(sk + i, i + 1);
        i = i + 1;
    }
    cws_set_share(sk);
    cws_my_pk(bufaddr(sb_ident));
    let v = rt_alloc(512);
    let h = 1;
    let n = sb_n;
    while h <= n fuel SB_MAXB {
        let vl = cws_vote(v, VoteKind.Finalize, 0, h, h - 1, sb_dig(h), 0);
        if vl == 0 || cw_decode_vote(mem_sl(v, 512, 0, vl), vl) != 1 {
            return 0;
        }
        sb_clen[h] = cw_encode_cert(sb_cp(h), VoteKind.Finalize, 0, h, h - 1, sb_dig(h), cw_vsig_s(), cw_ssig_s());
        h = h + 1;
    }
    let cl1 = sb_clen[1];
    if cw_decode_cert(mem_sl(sb_cp(1), 256, 0, cl1), cl1) != 1 {
        return 0;
    }
    return cwv_cert(bufaddr(sb_ident));
}

// --- a peer -------------------------------------------------------------------------

const SB_Q = 256;
const SB_QSZ = 133120;
const SB_QN = 34078720;        // SB_QSZ * SB_Q
var sb_qdue: [u64; SB_Q];
var sb_qlen: [u64; SB_Q];

// Peer BAD's Finalized answers at heights 5 mod 10 carry the seed signature
// in place of the vote signature (both valid points: only the pairing
// check tells), at 7 mod 10 a vote signature with its last byte flipped.
fn sb_corrupt(k: u64) -> u64 {
    let t = rv_txg();
    // GAP 2: a block by digest with its last byte flipped; GAP 1: every
    // finalization (below, at any height)
    if sb_gapmode == 2 && rv_ksub == 0 {
        if rv_decode(mem_sl(t, RV_TXN, 0, k), k) == 1 && rv_kind == 1 && rv_len > 0 {
            let ln = rv_len;
            if ln > 0 {
                let x = mem_sl(t, RV_TXN, wadd(rv_off, ln - 1), 1);
                store8(x, (load8(x) ^ 1) & 255);
            }
            return 1;
        }
        return 0;
    }
    if rv_ksub != 1 || (sb_gapmode != 1 && rv_kh % 10 != 5 && rv_kh % 10 != 7) {
        return 0;
    }
    let h = rv_kh;
    if rv_decode(mem_sl(t, RV_TXN, 0, k), k) != 1 || rv_kind != 1 {
        return 0;
    }
    let end = rv_off + rv_len;
    let m = mem_sl(t, RV_TXN, 0, end);
    pp_pos = rv_off;
    pp_varint(m, end, 64);
    pp_varint(m, end, 64);
    pp_varint(m, end, 64);
    let vs = mem_sl(t, RV_TXN, wadd(pp_pos, 32), 96);
    if h % 10 == 5 {
        rv_cpy(vs, vs + 48, 48);
    } else {
        store8(vs + 47, (load8(vs + 47) ^ 1) & 255);
    }
    return 1;
}

// GAP 3: the block the answer k carries (by digest, or after its
// finalization) with one more transaction (a 3-byte typed one) appended to
// its list, its header, so its digest, kept. The answer's new length.
const SB_XBN = 1048576;
var sb_xb: [u8; SB_XBN];
fn sb_body(k: u64) -> u64 {
    let t = rv_txg();
    let sub = rv_ksub;
    if sub > 1 || rv_decode(mem_sl(t, RV_TXN, 0, k), k) != 1 || rv_kind != 1 {
        return k;
    }
    let ro = rv_off;
    let end = ro + rv_len;
    let m = mem_sl(t, RV_TXN, 0, end);
    pp_pos = ro;
    if sub == 1 {
        pp_varint(m, end, 64);
        pp_varint(m, end, 64);
        pp_varint(m, end, 64);
        pp_pos = mem_add(pp_pos, 32 + 96);
    }
    if pp_err == 1 || pp_pos >= end {
        return k;
    }
    let pre = mem_sub(pp_pos, ro);
    let b = wadd(t, pp_pos);
    let be = wadd(t, end);
    if rlp_list(b, be) != 0 || rlp_list(rd_off, be) != 0 {
        return k;
    }
    let he = rd_end;
    if rlp_list(he, be) != 0 {
        return k;
    }
    let tp = rd_off;
    let te = rd_end;
    let x = bufaddr(sb_xb);
    rv_cpy(mem_sl(x, SB_XBN, 0, pre), mem_sl(t, RV_TXN, ro, pre), pre);
    let tpl = mem_sub(te, tp);
    let txl = mem_add(tpl, 4);
    let tl = mem_add(rlp_put_hdr_len(txl), txl);
    // the block's payload: its header, the longer list, the rest
    rlp_list(b, be);
    let h0 = rd_off;
    let hl = mem_sub(he, h0);
    let rl = mem_sub(be, te);
    let bl = mem_add(mem_add(hl, tl), rl);
    let p = pre;
    p = mem_add(p, rlp_put_hdr_s(x, SB_XBN, p, 0xc0, bl));
    rv_cpy(mem_sl(x, SB_XBN, p, hl), mem_sl(t, RV_TXN, wsub(h0, t), hl), hl);
    p = mem_add(p, hl);
    p = mem_add(p, rlp_put_hdr_s(x, SB_XBN, p, 0xc0, txl));
    rv_cpy(mem_sl(x, SB_XBN, p, tpl), mem_sl(t, RV_TXN, wsub(tp, t), tpl), tpl);
    p = mem_add(p, tpl);
    let y = mem_sl(x, SB_XBN, p, 4);
    store8(y, 0x83);
    store8(y + 1, 2);
    store8(y + 2, 0xab);
    store8(y + 3, 0xcd);
    p = mem_add(p, 4);
    rv_cpy(mem_sl(x, SB_XBN, p, rl), mem_sl(t, RV_TXN, wsub(te, t), rl), rl);
    p = mem_add(p, rl);
    let pf = p;
    return rv_resp(t, rv_id, mem_sl(x, SB_XBN, 0, pf), pf);
}

@span(sk, 32, lpk, 32) fn sb_peer(port: u64, sk: u64, lpk: u64, delay: u64, limit: u64, bad: u64) -> u64 {
    let c = rt_alloc(NS_BYTES);
    let buf = rt_alloc(1048576);
    let tx = rt_alloc(1048576);
    let q = rt_alloc(SB_QN);
    let fd = sk_connect(2130706433, port);
    if nc_dial(c, fd, 0, 0, sk, bufaddr(sb_ns), 5, lpk) != NsErr.None {
        exit(20);
    }
    let qh = 0;
    let qt = 0;
    let tok = sb_mul(1000, limit);
    let tt = sk_now_ms();
    let t0 = tt;
    let tend = mem_add(t0, 300000);
    let it = 0;
    while it <= 100000000 && sk_now_ms() < tend fuel 100000001 {
        if it == 100000000 {
            // the old loop's fuel ran out
            rt_fatal(70);
            return 0;
        }
        it = it + 1;
        let wait = 5;
        if qt < qh {
            let now = sk_now_ms();
            let due = sb_qdue[qt % SB_Q];
            if due <= now {
                wait = 0;
            } else if due - now < wait {
                wait = due - now;
            }
        }
        let n = NC_TIMEOUT;
        if wait > 0 {
            n = nc_recv(c, fd, buf, 1048576, wait);
        }
        if n == NS_FAIL {
            exit(0);
        }
        if n != NC_TIMEOUT {
            let rn = n;
            if pp_decode(mem_sl(buf, 1048576, 0, rn), rn, 1048576) == 1 && pp_kind == 0 && pp_ch == RV_CH {
                let ml = pp_len;
                let m = mem_sl(buf, 1048576, pp_off, ml);
                if rv_decode(m, ml) == 1 && rv_kind == 0 && wsub(qh, qt) < SB_Q {
                    let k = rv_answer(m);
                    if bad == 1 && sb_gapmode == 3 {
                        k = sb_body(k);
                    } else if bad == 1 {
                        sb_corrupt(k);
                    }
                    let kk = k;
                    let e = qh % SB_Q;
                    rv_cpy(mem_sl(q, SB_QN, SB_QSZ * e, kk), mem_sl(rv_txg(), RV_TXN, 0, kk), kk);
                    sb_qlen[e] = kk;
                    sb_qdue[e] = wadd(sk_now_ms(), delay);
                    qh = wadd(qh, 1);
                }
            }
        }
        let now = sk_now_ms();
        let j = 0;
        while j < SB_Q && qt < qh && sb_qdue[qt % SB_Q] <= now fuel SB_Q {
            j = j + 1;
            let e = qt % SB_Q;
            qt = qt + 1;
            let send = 1;
            if limit > 0 {
                tok = mem_add(tok, sb_mul(mem_sub(now, tt), limit));
                let cap = sb_mul(1000, limit);
                if tok > cap {
                    tok = cap;
                }
                tt = now;
                if tok < 1000 {
                    send = 0;
                } else {
                    tok = tok - 1000;
                }
            }
            if send == 1 {
                let ql = sb_qlen[e];
                let k = pp_data_s(tx, 1048576, RV_CH, mem_sl(q, SB_QN, SB_QSZ * e, ql), ql);
                if nc_send(c, fd, tx, k) != NsErr.None {
                    exit(0);
                }
            }
        }
    }
    exit(0);
    return 0;
}

// --- the node -----------------------------------------------------------------------

// The finalization at c (cl bytes, with its tag) of block d checked as
// sx_validator's vd_sync does; 1 ok.
@span(c, cl, d, 32) fn sb_check(c: u64, cl: u64, d: u64) -> u64 {
    let t = sb_us();
    let ok = cw_decode_cert(c, cl) == 1 && cw_kind == VoteKind.Finalize && mem_eq(cw_payload_s(), d, 32) == 1 && cwv_cert(bufaddr(sb_ident)) == 1;
    sb_bls_us = wadd(sb_bls_us, wsub(sb_us(), t));
    return ok;
}

@span(d, 32) fn sb_commit(d: u64, b: u64, bl: u64, view: u64, c: u64, cl: u64) -> u64 {
    let t = sb_us();
    vt_node_block(d, b, bl);
    vt_node_finalized(d, 0, view, c, cl);
    sb_exec_us = wadd(sb_exec_us, wsub(sb_us(), t));
    return vt_have_tip == 1 && mem_eq(bufaddr(vt_tip), d, 32) == 1;
}

// The message np_poll received, as a span inside its receive buffer.
@span(return, n) fn sb_npmsg(n: u64) -> u64 {
    return mem_sl(np_g_buf(), NP_RCAP, wsub(np_msg, np_buf), n);
}

// MODE 0: Block(N), then its missing parents one at a time.
fn sb_walk(t0: u64) -> u64 {
    let n = sb_n;
    let top = sb_dig(n);
    rv_want(top, t0);
    let now = t0;
    let tend = mem_add(t0, 600000);
    let it = 0;
    while it <= 100000000 && now < tend fuel 100000001 {
        if it == 100000000 {
            // the old loop's fuel ran out
            px_exit(70);
            return 0;
        }
        it = it + 1;
        rv_tick(now);
        if np_poll(1) == 1 && np_ch == RV_CH {
            let mn = np_len;
            let m = sb_npmsg(mn);
            if rv_on_msg(np_from, m, mn, sk_now_ms()) == 2 {
                let t = sb_us();
                let bl = rv_len;
                vt_node_block(rv_got_digg(), mem_sl(m, mn, rv_off, bl), bl);
                sb_exec_us = wadd(sb_exec_us, wsub(sb_us(), t));
                // the first block missing on the way back to the tip
                let s = vt_find(top);
                let done = 0;
                let w = 0;
                while w <= 100000 && s != VT_NONE fuel 100001 {
                    if w == 100000 {
                        // the old loop's fuel ran out
                        px_exit(70);
                        return 0;
                    }
                    w = w + 1;
                    let pd = mem_sl(bufaddr(vt_par), VT_N * 32, wmul(32, s), 32);
                    if mem_eq(pd, bufaddr(vt_tip), 32) == 1 {
                        done = 1;
                        break;
                    }
                    let p = vt_find(pd);
                    if p == VT_NONE {
                        rv_want(pd, sk_now_ms());
                    }
                    s = p;
                }
                if done == 1 {
                    let cl = sb_clen[n];
                    let c = mem_sl(sb_cp(n), 256, 0, cl);
                    if sb_check(c, cl, top) == 0 {
                        return 0;
                    }
                    let t1 = sb_us();
                    vt_node_finalized(top, 0, n, c, cl);
                    sb_exec_us = wadd(sb_exec_us, wsub(sb_us(), t1));
                    return vt_have_tip == 1 && mem_eq(bufaddr(vt_tip), top, 32) == 1;
                }
            }
        }
        now = sk_now_ms();
    }
    return 0;
}

// The picked sync entry's digest (rv_sy_d, in the resolver's sync digests).
@span(return, 32) fn sb_sydig() -> u64 {
    return mem_sl(rv_sy_digg(), RV_SY_DIGN, wsub(rv_sy_d, rv_sy_digg()), 32);
}
// The n bytes at p, which rv_sy_pick_at points into the resolver's sync
// buffer, as a span (halts unless they lie in it).
@span(return, n) fn sb_syin(p: u64, n: u64) -> u64 {
    return mem_sl(rv_sy_bufg(), RV_SY_BUFN, wsub(p, rv_sy_bufg()), n);
}

// MODE 2: a run whose top finalization checks commits every block of it,
// the ones below deferred; 1 at block N.
var sb_top: u64;
var sb_dv_ok: u64;
var sb_dv_bad: u64;
var sb_dv_us: u64;
fn sb_run_top(k: u64, now: u64) -> u64 {
    // gap blocks: the run ends at its last finalization
    let run = rv_sy_cut(k);
    if run == 0 {
        return 0;
    }
    k = rv_sy_len(run);
    if k == 0 || k > SB_BATCH {
        // never: rv_sy_run returns at most the batch it was given
        px_exit(70);
        return 0;
    }
    let gap = rv_sy_rgap;
    let t = sb_us();
    let good = 1;
    let bad = rv_sy_fin(k - 1);
    let i = 0;
    while i < k && i < SB_BATCH fuel SB_BATCH {
        rv_sy_pick_at(i);
        let cs = sb_cbs(i);
        sb_len[i] = 0;
        let scl = rv_sy_cl;
        if scl != 0 {
            if scl >= 256 {
                px_exit(70);
                return 0;
            }
            let sl1 = scl + 1;
            sb_len[i] = sl1;
            store8(cs, VoteKind.Finalize);
            rv_cpy(mem_sl(cs, 256, 1, scl), sb_syin(rv_sy_c, scl), scl);
            if cw_decode_cert(mem_sl(cs, 256, 0, sl1), sl1) == 0 || cw_kind != VoteKind.Finalize || mem_eq(cw_payload_s(), sb_sydig(), 32) == 0 {
                if good == 1 {
                    bad = rv_sy_fin(i);
                }
                good = 0;
            }
        }
        i = i + 1;
    }
    sb_batches = wadd(sb_batches, 1);
    let ok = 0;
    if good == 1 {
        rv_sy_pick_at(k - 1);
        let tl = sb_len[k - 1];
        if cw_decode_cert(mem_sl(sb_cbs(k - 1), 256, 0, tl), tl) == 1 && cwv_cert(bufaddr(sb_ident)) == 1 {
            ok = k;
        }
    }
    if ok == 0 && gap == 1 {
        sb_bfail = wadd(sb_bfail, 1);
        sb_bls_us = wadd(sb_bls_us, wsub(sb_us(), t));
        if bad == 0 {
            px_exit(70);
            return 0;
        }
        rv_sy_refuse(run, bad, now);
        return 0;
    }
    if ok == 0 {
        // one by one, up to the first bad one
        sb_bfail = wadd(sb_bfail, 1);
        while ok < k && ok < SB_BATCH fuel SB_BATCH {
            rv_sy_pick_at(ok);
            let ol = sb_len[ok];
            if cw_decode_cert(mem_sl(sb_cbs(ok), 256, 0, ol), ol) == 0 || cw_kind != VoteKind.Finalize || mem_eq(cw_payload_s(), sb_sydig(), 32) == 0 || cwv_cert(bufaddr(sb_ident)) != 1 {
                break;
            }
            ok = ok + 1;
        }
    }
    sb_bls_us = wadd(sb_bls_us, wsub(sb_us(), t));
    if ok == 0 {
        let f0 = rv_sy_fin(0);
        if f0 == 0 {
            px_exit(70);
            return 0;
        }
        rv_sy_refuse(run, f0, now);
        return 0;
    }
    let rok = rv_sy_accept(run, ok);
    if rok == 0 {
        return 0;
    }
    let topok = 0;
    if ok == k && good == 1 {
        topok = 1;
    }
    i = 0;
    while i < ok && i < SB_BATCH fuel SB_BATCH {
        rv_sy_pick_at(0);
        let ln = sb_len[i];
        let cc = mem_sl(sb_cbs(i), 256, 0, ln);
        let view = 0;
        if ln != 0 {
            cw_decode_cert(cc, ln);
            view = cw_view;
        }
        let cl = ln;
        if topok == 1 && i + 1 < ok {
            cl = 0;
        }
        let done = sb_commit(sb_sydig(), rv_sy_b, rv_sy_bl, view, cc, cl);
        if done == 0 {
            rv_sy_unapplied(rok, now);
            return 0;
        }
        if cl == 0 {
            rv_sy_apply(rok, 1, now);
        } else {
            rv_sy_apply(rok, 0, now);
        }
        if vt_tip_num == sb_n {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The digest of the block rv_dv_at last found (call only when it found one):
// the block store's entry for rv_dv_hh, looked up again as a span.
@span(return, 32) fn sb_dvd() -> u64 {
    return bs_ed(bs_by_height(rv_dv_hh));
}

// Deferred finalizations, as sx_validator's vd_dv_tick: up to SB_BATCH as
// one batch, one by one when it fails.
fn sb_dv_tick() -> u64 {
    let n = rv_dv_count();
    if n == 0 {
        return 0;
    }
    if n > SB_BATCH {
        n = SB_BATCH;
    }
    cwv_batch_reset();
    let good = 1;
    let i = 0;
    while i < n && i < SB_BATCH fuel SB_BATCH {
        let d = rv_dv_at(i);
        let c = sb_dvs(i);
        sb_len[i] = 0;
        let dcl = rv_dv_ccl;
        if d != 0 && dcl < 256 {
            store8(c, VoteKind.Finalize);
            rv_cpy(mem_sl(c, 256, 1, dcl), mem_sl(rv_dv_bufg(), RV_DV_BUFN, wsub(rv_dv_c, rv_dv_bufg()), dcl), dcl);
            sb_len[i] = dcl + 1;
        }
        let cl = sb_len[i];
        if cl == 0 {
            good = 0;
        } else if cw_decode_cert(mem_sl(c, 256, 0, cl), cl) == 0 || cw_kind != VoteKind.Finalize || mem_eq(cw_payload_s(), sb_dvd(), 32) == 0 || cwv_batch_add() != 1 {
            good = 0;
        }
        i = i + 1;
    }
    let all = 0;
    if good == 1 && cwv_batch_check(bufaddr(sb_ident)) == 1 {
        all = 1;
    }
    i = 0;
    while i < n && i < SB_BATCH fuel SB_BATCH {
        let ok = all;
        let cl2 = sb_len[i];
        if all == 0 && cl2 != 0 {
            let d2 = rv_dv_at(i);
            if d2 != 0 && cw_decode_cert(mem_sl(sb_dvs(i), 256, 0, cl2), cl2) == 1 && cw_kind == VoteKind.Finalize && mem_eq(cw_payload_s(), sb_dvd(), 32) == 1 && cwv_cert(bufaddr(sb_ident)) == 1 {
                ok = 1;
            }
        }
        if ok == 1 && rv_dv_store(i) == 1 {
            sb_dv_ok = wadd(sb_dv_ok, 1);
        } else if ok == 0 {
            sb_dv_bad = wadd(sb_dv_bad, 1);
        }
        i = i + 1;
    }
    rv_dv_pop(n);
    return n;
}

// MODE 1: the window, runs of held heights checked as one batch, as
// sx_validator's vd_sync.
const SB_BATCH = 32;
const SB_CBN = 8192;           // 256 * SB_BATCH
@range(256) var sb_len: [u64; SB_BATCH];
var sb_cb: [u8; SB_CBN];       // a run's finalizations, 256 bytes each
var sb_dvb: [u8; SB_CBN];      // the deferred ones being checked
var sb_batches: u64;
var sb_bfail: u64;
@span(return, 256) @pre(i < SB_BATCH) fn sb_cbs(i: u64) -> u64 {
    return mem_sl(bufaddr(sb_cb), SB_CBN, 256 * i, 256);
}
@span(return, 256) @pre(i < SB_BATCH) fn sb_dvs(i: u64) -> u64 {
    return mem_sl(bufaddr(sb_dvb), SB_CBN, 256 * i, 256);
}
// MODE 1's run: its finalizations checked as one batch (one by one when
// it fails) and committed up to the first bad one; 1 at block N.
fn sb_run_batch(k: u64, now: u64) -> u64 {
    let run = rv_sy_cut(k);
    if run == 0 {
        return 0;
    }
    k = rv_sy_len(run);
    if k > SB_BATCH {
        // never: rv_sy_run returns at most the batch it was given
        px_exit(70);
        return 0;
    }
    let t = sb_us();
    cwv_batch_reset();
    let good = 1;
    let i = 0;
    while i < k && i < SB_BATCH fuel SB_BATCH {
        rv_sy_pick_at(i);
        let cs = sb_cbs(i);
        let scl = rv_sy_cl;
        if scl >= 256 {
            px_exit(70);
            return 0;
        }
        let sl1 = scl + 1;
        sb_len[i] = sl1;
        store8(cs, VoteKind.Finalize);
        rv_cpy(mem_sl(cs, 256, 1, scl), sb_syin(rv_sy_c, scl), scl);
        if cw_decode_cert(mem_sl(cs, 256, 0, sl1), sl1) == 0 || cw_kind != VoteKind.Finalize || mem_eq(cw_payload_s(), sb_sydig(), 32) == 0 || cwv_batch_add() != 1 {
            good = 0;
        }
        i = i + 1;
    }
    sb_batches = wadd(sb_batches, 1);
    let ok = 0;
    if good == 1 && cwv_batch_check(bufaddr(sb_ident)) == 1 {
        ok = k;
    } else {
        // one by one, up to the first bad one
        sb_bfail = wadd(sb_bfail, 1);
        while ok < k && ok < SB_BATCH fuel SB_BATCH {
            rv_sy_pick_at(ok);
            let ol = sb_len[ok];
            if cw_decode_cert(mem_sl(sb_cbs(ok), 256, 0, ol), ol) == 0 || cw_kind != VoteKind.Finalize || mem_eq(cw_payload_s(), sb_sydig(), 32) == 0 || cwv_cert(bufaddr(sb_ident)) != 1 {
                break;
            }
            ok = ok + 1;
        }
    }
    sb_bls_us = wadd(sb_bls_us, wsub(sb_us(), t));
    if ok == 0 {
        let f0 = rv_sy_fin(0);
        if f0 == 0 {
            px_exit(70);
            return 0;
        }
        rv_sy_refuse(run, f0, now);
        return 0;
    }
    let rok = rv_sy_accept(run, ok);
    if rok == 0 {
        return 0;
    }
    i = 0;
    while i < ok && i < SB_BATCH fuel SB_BATCH {
        rv_sy_pick_at(0);
        let cl = sb_len[i];
        let cc = mem_sl(sb_cbs(i), 256, 0, cl);
        cw_decode_cert(cc, cl);
        if sb_commit(sb_sydig(), rv_sy_b, rv_sy_bl, cw_view, cc, cl) == 0 {
            rv_sy_unapplied(rok, now);
            return 0;
        }
        rv_sy_apply(rok, 0, now);
        if vt_tip_num == sb_n {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn sb_window(t0: u64) -> u64 {
    let now = t0;
    rv_sy_set(mem_inc(vt_tip_num), bufaddr(vt_tip));
    let tend = mem_add(t0, 600000);
    let it = 0;
    while it <= 100000000 && now < tend fuel 100000001 {
        if it == 100000000 {
            // the old loop's fuel ran out
            px_exit(70);
            return 0;
        }
        it = it + 1;
        rv_sy_tick(now);
        if np_poll(1) == 1 && np_ch == RV_CH {
            let mn = np_len;
            rv_on_msg(np_from, sb_npmsg(mn), mn, sk_now_ms());
        }
        now = sk_now_ms();
        let k = rv_sy_run(now, SB_BATCH);
        if k == 0 && sb_top == 1 {
            let t = sb_us();
            sb_dv_tick();
            sb_dv_us = wadd(sb_dv_us, wsub(sb_us(), t));
        }
        if k > 0 && sb_top == 1 {
            if sb_run_top(k, now) == 1 {
                return 1;
            }
            rv_sy_set(mem_inc(vt_tip_num), bufaddr(vt_tip));
        } else if k > 0 {
            if sb_run_batch(k, now) == 1 {
                return 1;
            }
            rv_sy_set(mem_inc(vt_tip_num), bufaddr(vt_tip));
        }
    }
    return 0;
}

fn main() -> u64 {
    if argc() < 6 {
        return 2;
    }
    let mode = sb_num(sys_argv(1));
    let delay = sb_num(sys_argv(2));
    let npeer = sb_num(sys_argv(3));
    let limit = sb_num(sys_argv(4));
    let dir = sys_argv(5);
    let dl = sys_n;
    if dl > 4096 {
        // never: sys_argv halts past 4096 bytes
        px_exit(1);
        return 1;
    }
    let badp = 0;
    if argc() > 6 {
        badp = sb_num(sys_argv(6));
    }
    if argc() > 7 {
        sb_gapmode = sb_num(sys_argv(7));
    }
    if sb_gapmode == 1 && mode != 2 {
        return 2;
    }
    // npeer + 1 > NP_MAX (sb_num's values stay below 2^64 - 1)
    if npeer == 0 || npeer >= NP_MAX {
        return 2;
    }
    keccak_init();
    if sb_load() == 0 || sb_n == 0 {
        return 3;
    }
    let ts = sk_now_ms();
    if sb_sign() != 1 {
        return 4;
    }
    let sign_ms = mem_sub(sk_now_ms(), ts);
    // the peers' store
    rv_init(sk_now_ms());
    if bs_open(sb_path(dir, dl, bufaddr(sb_ext)), 65536) != 1 {
        return 5;
    }
    let h = 1;
    let n = sb_n;
    while h <= n fuel SB_MAXB {
        let cl = mem_sub(sb_clen[h], 1);
        let z = 0;
        let bo = sb_boff[h];
        let bl = sb_blen[h];
        if sb_gap(h) == 1 {
            bs_put(h, sb_dig(h), mem_sl(sb_cp(h), 256, 1, z), z, mem_sl(bufaddr(sb_bbuf), SB_BBUFN, bo, bl), bl);
        } else {
            bs_put(h, sb_dig(h), mem_sl(sb_cp(h), 256, 1, cl), cl, mem_sl(bufaddr(sb_bbuf), SB_BBUFN, bo, bl), bl);
        }
        h = h + 1;
    }
    let sks = rt_alloc(32 * NP_MAX);
    let keys = rt_alloc(32 * NP_MAX);
    let i = 0;
    while i <= npeer && i < NP_MAX fuel NP_MAX {
        sb_key(sks + 32 * i, i + 1);
        ed25519_pubkey(sks + 32 * i, keys + 32 * i);
        i = i + 1;
    }
    npv_init(sks, bufaddr(sb_ns), 5, keys, npeer + 1, 0);
    let port = sb_listen();
    flush();
    i = 1;
    while i <= npeer && i < NP_MAX fuel NP_MAX {
        let pid = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
        if pid == 0 {
            sb_peer(port, sks + 32 * i, keys, delay, limit, i == badp);
        }
        i = i + 1;
    }
    // the node's own store, empty
    sys_close(bs_fd);
    if bs_open(sb_path(dir, dl, bufaddr(sb_ext2)), 65536) != 1 {
        return 5;
    }
    let now = sk_now_ms();
    let tc = now;
    let tce = mem_add(tc, 10000);
    let it = 0;
    while it <= 1000000 && np_connected() < npeer && now < tce fuel 1000001 {
        if it == 1000000 {
            // the old loop's fuel ran out
            px_exit(70);
            return 1;
        }
        it = it + 1;
        np_poll(20);
        now = sk_now_ms();
    }
    if np_connected() < npeer {
        return 6;
    }
    let t0 = sk_now_ms();
    let ok = 0;
    if mode == 0 {
        ok = sb_walk(t0);
    } else {
        if mode == 2 {
            sb_top = 1;
        }
        ok = sb_window(t0);
    }
    let ms = mem_sub(sk_now_ms(), t0);
    if ms < 1 {
        ms = 1;
    }
    // the deferred finalizations left, checked after the last block
    let tdv = sb_us();
    let dv = 0;
    while dv <= 1000 && rv_dv_count() > 0 fuel 1001 {
        if dv == 1000 {
            // the old loop's fuel ran out
            px_exit(70);
            return 1;
        }
        dv = dv + 1;
        sb_dv_tick();
    }
    sb_dv_us = wadd(sb_dv_us, wsub(sb_us(), tdv));
    put('s'); put('y'); put('n'); put('c'); put('_'); put('b'); put('e'); put('n'); put('c'); put('h');
    sb_kv(1, mode);
    sb_kv(2, npeer);
    sb_kv(3, delay);
    sb_kv(4, limit);
    sb_kv(5, vt_tip_num);
    sb_kv(6, ms);
    sb_kv(7, sb_mul(vt_tip_num, 1000) / ms);
    sb_kv(8, sb_bls_us);
    sb_kv(9, sb_exec_us);
    sb_kv(10, mem_add(rv_reqs, rv_sy_req));
    sb_kv(11, mem_add(rv_tmos, rv_sy_tmo));
    sb_kv(12, mem_add(rv_errs, rv_sy_err));
    sb_kv(13, mem_add(rv_bad, rv_sy_bad));
    sb_kv(14, sb_batches);
    sb_kv(15, sb_bfail);
    sb_kv(16, sb_dv_ok);
    sb_kv(17, sb_dv_bad);
    sb_kv(18, sb_dv_us);
    sb_kv(19, rv_sy_gap);
    sb_kv(20, rv_body_bad);
    put(10);
    flush();
    na_eputs(bufaddr(sb_m_sign), 32);
    na_enum(sign_ms);
    na_eput(10);
    na_eflush();
    if ok == 1 && vt_tip_num == sb_n {
        return 0;
    }
    return 1;
}
