// node/rpc_proof.tl's seam (pf_*) for the witness build (node/witness.tl,
// node/state_store.tl): proofs are read off the head block's post-state
// trie, which state_store keeps after the block's state_root (ws_post, the
// changed storage tries in ws_post_st) until the next block or eth_call
// opens a block. Its nodes are the parent state's W lines (eth_getProof at
// N - 1 of every account and slot the block touched) with the block's
// writes applied, so every account and slot in the head block's prestate
// (A / S lines) proves exactly, and so does an absent key whose path leaves
// the trie inside revealed nodes; a path that reaches a node the witness
// did not carry is unavailable (the request answers "state unavailable"),
// as is a block whose root could not be computed (no W lines: the
// prestate-only follower) or does not match its header's.
//
// Such a request prints "proof_miss <eth_getProof request>" (the address
// and every key as words, at the block's number) on stdout: the witness
// fetcher (scripts/node-witness/fetch-proofs.sh, fetch-live.sh with
// PROOFS=<file>) asks upstream for it and sends the nodes back as M lines
// (rpc_state_sparse.tl witness_more), after which the same request
// answers from them. The nodes are reached only through the hashes of the
// verified post-state trie, so they are checked against the block's state
// root as they are read.

@deterministic;

var pf_nib: [u8; 64];  // 64 nibbles of the hashed key
var pf_h: [u8; 64];    // scratch
var pf_wv: u64;      // value bytes of the last pf_get
var pf_wvl: u64;
var pf_vgen: u64;     // ws_post_gen + 1 of the trie whose root was checked
var pf_vok: u64;      // 1: that root is the head header's state root
var pf_miss: u64;     // 1: the request reached a node the witness lacks
var pf_misses: u64;   // proof_miss lines printed

// ws_post's root (state_store.tl maps it with the witness state).
@halts("unreviewed") @span(return, 32) fn pf_post_rootp() -> u64 {
    if ws_post_root == 0 {
        exit(SV_HALT);
    }
    return ws_post_root;
}

fn pf_ready() -> u64 {
    pf_miss = 0;
    if ws_post_ok == 0 || ws_post_gen != ws_gen {
        return 1;
    }
    // the kept trie must be the head block's state: its root equal to the
    // header's (checked once per trie)
    if pf_vgen != wadd(ws_post_gen, 1) {
        pf_vgen = wadd(ws_post_gen, 1);
        pf_vok = 0;
        let s = rs_slot(rs_head);
        if s != RS_NONE && rpc_open(s) == 1 {
            let sr = fld(imp_inner(fld(rpc_root, 0)), 3);
            if sr < POOL && pl[sr] == 32 && mem_eq(pool_span(sr, 32), pf_post_rootp(), 32) == 1 {
                pf_vok = 1;
            }
        }
    }
    if pf_vok == 0 {
        return 1;
    }
    return 0;
}

// Older blocks: the witness build keeps only the head block's post-state
// trie.
@total fn pf_goto(b: u64, root32: StateRoot) -> u64 {
    return 1;
}

// After every eth_getProof (rpc_proof.tl m_get_proof): a request that
// reached a missing node at the head prints its proof_miss line.
fn pf_home() -> u64 {
    if pf_miss == 0 {
        return 0;
    }
    pf_miss = 0;
    pf_misses = wadd(pf_misses, 1);
    let p = pf_cat(0, rm_pf_miss, 80);
    pf_emit(p);
    put_hex(bufaddr(pf_addr), 20);
    put('"'); put(','); put('[');
    let i = 0;
    while i < pf_nk && i < PF_MAXK fuel PF_MAXK {
        if i > 0 {
            put(',');
        }
        put('"'); put('0'); put('x');
        put_hex(pf_keyp(i), 32);
        put('"');
        i = i + 1;
    }
    put(']'); put(',');
    p = pf_cat_qty(0, pf_at);
    put('"');
    pf_emit(p);
    put('"'); put(']'); put('}'); put('\n');
    flush();
    return 0;
}

var rm_pf_miss: [u8; 80] = "proof_miss {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getProof\",\"params\":[\"0x";

// The first n bytes of pf_msg on stdout.
fn pf_emit(n: u64) -> u64 {
    let i = 0;
    while i < n && i < PF_MSGN fuel 256 {
        put(load8(mem_sl(pf_msgp(), PF_MSGN, i, 1)));
        i = i + 1;
    }
    return 0;
}

@total fn pf_oldest() -> u64 {
    return 18446744073709551615;
}

@span(k, kl) fn pf_key_nibs(k: u64, kl: u64) -> u64 {
    keccak256(k, kl, bufaddr(pf_h));
    let i = 0;
    while i < 32 fuel 32 {
        pf_nib[2 * i] = pf_h[i] >> 4;
        pf_nib[2 * i + 1] = pf_h[i] & 15;
        i = i + 1;
    }
    return 0;
}

// Walks trie id along pf_nib, writing every node (emit 1); 1 found (pf_wv,
// pf_wvl), 0 absent, 2 a node is not in the witness.
fn pf_walk(id: u64, emit: u64) -> u64 {
    let d = 0;
    let n = id;
    let it = 0;
    while it < 130 fuel 130 {
        it = it + 1;
        n = wt_resolve(n);
        if n >= WT_MAXN || d > 64 {
            exit(WT_HALT);
        }
        let k = WtKind(wn_kind[n]);
        if k == WtKind.Empty {
            return 0;
        }
        if k == WtKind.Hash {
            pf_miss = 1;
            return 2;
        }
        if emit == 1 {
            let save = wt_sp;
            let e = wt_salloc(WT_ENCN);
            let el = wt_enc(n, e);
            if el > WT_ENCN {
                exit(WT_HALT);
            }
            rj_hex(e, el);
            wt_sp = save;
        }
        let rest = 64 - d;
        if k == WtKind.Leaf {
            if wn_b[n] == rest && mem_eq(wt_mem(wn_a[n], rest), mem_sl(bufaddr(pf_nib), 64, d, rest), rest) == 1 {
                pf_wv = wn_c[n];
                pf_wvl = wn_d[n];
                return 1;
            }
            return 0;
        }
        if k == WtKind.Ext {
            let pl = wn_b[n];
            if pl > rest || mem_eq(wt_mem(wn_a[n], pl), mem_sl(bufaddr(pf_nib), 64, d, pl), pl) == 0 {
                return 0;
            }
            d = d + pl;
            n = wn_c[n];
        } else {
            if d >= 64 {
                return 0;
            }
            n = wt_chld(wt_mem(wn_a[n], 128), pf_nib[d]);
            d = d + 1;
        }
    }
    return 2;
}

// 1 exists (pf_nonce, pf_bal, pf_ch, pf_sroot), 0 absent, 2 unavailable.
@unspecced("pf_nonce is decoded from a proof trie leaf: no term names a decoded field") @span(addr20, 20) fn pf_account(addr20: u64) -> u64 {
    pf_key_nibs(addr20, 20);
    let r = pf_walk(ws_post, 0);
    if r != 1 {
        pf_nonce = 0;
        sv_zero(bufaddr(pf_bal), 32);
        sv_zero(bufaddr(pf_ch), 32);
        sv_zero(bufaddr(pf_sroot), 32);
        return r;
    }
    let e = wadd(pf_wv, pf_wvl);
    wt_item(pf_wv, e);
    let q = wt_ip;
    let qe = wadd(wt_ip, wt_il);
    q = wt_item(q, qe);
    let nl = wt_il;
    pf_nonce = wt_be(wt_mem(wt_ip, nl), nl);
    q = wt_item(q, qe);
    let bl = wt_il;
    if bl > 32 {
        exit(SV_HALT);
    }
    ws_align(bufaddr(pf_bal), wt_ip, bl);
    q = wt_item(q, qe);
    mem_copy(bufaddr(pf_sroot), wt_ip, 32);
    q = wt_item(q, qe);
    mem_copy(bufaddr(pf_ch), wt_ip, 32);
    return 1;
}

@span(addr20, 20) fn pf_acct_nodes(addr20: u64) -> u64 {
    pf_key_nibs(addr20, 20);
    if pf_walk(ws_post, 1) == 2 {
        return 1;
    }
    return 0;
}

// The account's post-state storage trie: its changed trie, else its storage
// root resolved from the witness.
@span(addr20, 20) fn pf_strie(addr20: u64) -> u64 {
    let i = sv_find(addr20);
    if i != SV_NONE {
        if i >= SV_MAXA {
            exit(SV_HALT);
        }
        let st = load64(mem_sl(ws_postp(), WS_POSTB, 8 * i, 8));
        if st != 0 {
            return st - 1;
        }
    }
    pf_account(addr20);
    return wt_trie(bufaddr(pf_sroot));
}

@span(addr20, 20, key32, 32, out32, 32) fn pf_slot(addr20: u64, key32: u64, out32: u64) -> u64 {
    let t = pf_strie(addr20);
    pf_key_nibs(key32, 32);
    let r = pf_walk(t, 0);
    sv_zero(out32, 32);
    if r == 2 {
        return 1;
    }
    if r == 1 {
        wt_item(pf_wv, wadd(pf_wv, pf_wvl));
        let il = wt_il;
        if il <= 32 {
            ws_align(out32, wt_ip, il);
        }
    }
    return 0;
}

@span(addr20, 20, key32, 32) fn pf_slot_nodes(addr20: u64, key32: u64) -> u64 {
    let t = pf_strie(addr20);
    pf_key_nibs(key32, 32);
    if pf_walk(t, 1) == 2 {
        return 1;
    }
    return 0;
}
