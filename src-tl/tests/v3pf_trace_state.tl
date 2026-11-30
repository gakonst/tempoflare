// v3pf_trace_state.tl: a test-only state front (tests/node/v3_pf_keys/run.sh
// builds the offline builder with STATE_API naming it, in place of
// node/state_api.tl): every node/iface.tl state call forwards to the
// backend's bk_state_* as there, and every read the executor makes of the
// state (an exec-table miss) is printed with the transaction it belongs to,
// "PFR <tx> A <addr>" or "PFR <tx> S <addr> <slot>" (tx 0: before the
// block's first transaction), after "PFX <tx> ..." naming each transaction
// when its first read comes: the keys node/state_disk3_pf.tl derives for it
// (v3k_*) as "PFK <tx> A <addr>" / "PFK <tx> S <addr> <slot>". Never linked
// into a node.

var pft_last: u64;
var pft_n: u64;
var pft_blk: u64;

@span(p, n) fn pft_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        let b = load8(p + i);
        let h = b >> 4;
        let l = b & 15;
        if h < 10 { put(48 + h); } else { put(87 + h); }
        if l < 10 { put(48 + l); } else { put(87 + l); }
        i = i + 1;
    }
    return 0;
}

// The transaction the handler runs now: a new one gets its number and its
// derived keys printed.
fn pft_tx() -> u64 {
    if hd_ctx_tx == 0 {
        return 0;
    }
    if hd_ctx_tx != pft_last {
        if pft_last == 0 && hd_env != 0 {
            // the block's fee keys, once its beneficiary is known
            v3k_reset();
            // the handler runs the block import.tl holds: its env is imp_env
            if hd_env != imp_env {
                exit(97);
            }
            v3k_block_fees(d3pf_coinbase(), v3k_c20(0x20c00000, 0));
            pft_keys(0);
        }
        pft_last = hd_ctx_tx;
        pft_n = wadd(pft_n, 1);
        v3k_from_tx1(hd_ctx_tx, hd_snd());
        pft_keys(pft_n);
    }
    return pft_n;
}

// The derived keys, "PFK <tx> ..."
fn pft_keys(t: u64) -> u64 {
    if 1 == 1 {
        let i = 0;
        while i < v3k_n && i < V3K_CAP fuel V3K_CAP {
            put(80); put(70); put(75); put(32); put_num(t); put(32);
            let e = v3k_ep(i);
            if load64(e) == 1 {
                put(65); put(32); pft_hex(e + 8, 20);
            } else {
                put(83); put(32); pft_hex(e + 8, 20); put(32); pft_hex(e + 32, 32);
            }
            put(10);
            i = i + 1;
        }
    }
    return 0;
}

@span(addr20, 20) fn pft_a(c: u64, addr20: u64) -> u64 {
    let t = pft_tx();
    put(80); put(70); put(82); put(32); put_num(t); put(32); put(c); put(32); pft_hex(addr20, 20); put(10);
    return 0;
}

@span(addr20, 20, slot32, 32) fn pft_s(addr20: u64, slot32: u64) -> u64 {
    let t = pft_tx();
    put(80); put(70); put(82); put(32); put_num(t); put(32); put(83); put(32); pft_hex(addr20, 20); put(32); pft_hex(slot32, 32); put(10);
    return 0;
}

// The block node/import.tl runs (hd_hx_t0 / hd_hx_n and imp_senders, as
// node/state_disk3_pftx.tl's d3pf_block reads them at state_begin_block):
// the expiring nonce hash v3k_exph makes for each transaction there,
// compared with the handler's own (hd_chctx_get) when the transaction
// runs: "PFE <tx> 1" alike, "PFE <tx> 0" not.
var pft_w: [u8; 64];
var pft_t0: u64;
var pft_n0: u64;
var pft_eh: [u8; 2162688];       // 33 per tx (65536): made | hash
fn pft_block_hashes() -> u64 {
    pft_t0 = hd_hx_t0;
    pft_n0 = hd_hx_n;
    let k = 0;
    while k < pft_n0 && k < IMP_MAX_TX && imp_senders != 0 fuel 65536 {
        pft_eh[33 * k] = 0;
        if imp_px_need == 0 || load8(imp_px_need + k) == 0 {
            v3k_reset();
            let t = wadd(pft_t0, k);
            let snd = imp_sender_at(k);
            if v3k_from_tx(t, snd) == 1 && v3k_exph(t, snd, bufaddr(pft_eh) + 33 * k + 1) == 1 {
                pft_eh[33 * k] = 1;
            }
        }
        k = k + 1;
    }
    v3k_reset();
    return 0;
}

// The fields admission holds (node/state_disk3_pftx.tl): the keys, and the
// expiring nonce's seen entry from the handler's hash.
@span(snd, 20) fn v3k_from_tx1(tx: u64, snd: u64) -> u64 {
    v3k_reset();
    if v3k_from_tx(tx, snd) == 1 {
        let c = hd_chctx_get();
        v3k_expiring(c);
        let d = 65536;
        if tx >= pft_t0 {
            d = tx - pft_t0;
        }
        if d < pft_n0 && d < 65536 {
            let e = bufaddr(pft_eh) + 33 * d;
            put(80); put(70); put(69); put(32); put_num(pft_n); put(32);
            if load8(e) == 1 && mem_eq(e + 1, c, 32) == 1 { put(49); } else { put(48); }
            put(10);
        }
    }
    return 0;
}

fn state_begin_block(number: u64, parent_root32: u64) -> u64 {
    put(80); put(70); put(66); put(32); put_num(number); put(10);
    pft_last = 0;
    // the handler names the next transaction when it starts it: until
    // then, reads are the block's own (tx 0), not the last block's last
    hd_ctx_tx = 0;
    let r = bk_state_begin_block(number, parent_root32);
    pft_block_hashes();
    // the block's own keys (tx 0): its accounts and the ring from the
    // pointer's value now (a read the trace does not print)
    let w = bufaddr(pft_w);
    hd_zero(w, 32);
    store8(w + 31, 3);
    bk_state_sload(v3k_nonce(), w, w + 32);
    v3k_reset();
    let ptr = 0;
    let j = 56;
    while j < 64 fuel 8 {
        ptr = (ptr << 8) | load8(w + j);
        j = j + 1;
    }
    v3k_block(ptr, 2100);
    pft_keys(0);
    return r;
}
// node/state_disk3_pftx.tl's d3pf_block reads the block ahead into disk3's
// table (node/state_disk3_pfb.tl, not linked here: this build's backend is
// the full state's, and only disk3's bk_state_begin_block calls it).
fn d3pf_txs(t0: u64, n: u64, senders: u64, need: u64, coinbase: u64) -> u64 { return 0; }
fn state_commit() -> u64 { return bk_state_commit(); }
fn state_abort() -> u64 { return bk_state_abort(); }
@span(addr20, 20, bal32, 32, codehash32, 32) fn state_account(addr20: u64, bal32: u64, codehash32: u64) -> u64 { pft_a(65, addr20); return bk_state_account(addr20, bal32, codehash32); }
@span(addr20, 20, bal32, 32, codehash32, 32) fn state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: u64) -> u64 { return bk_state_set_account(addr20, nonce, bal32, codehash32); }
@span(addr20, 20, slot32, 32, out32, 32) fn state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 { pft_s(addr20, slot32); return bk_state_sload(addr20, slot32, out32); }
@span(addr20, 20, slot32, 32, val32, 32) fn state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 { return bk_state_sstore(addr20, slot32, val32); }

// The write-back's trie-key offer (exec/tempo.tl tp_hk), to the backend.
@total @span(k32, 32, h32, 32) fn state_hslot_offer(k32: u64, h32: u64) -> u64 { return bk_state_hslot_offer(k32, h32); }
@span(codehash32, 32) fn state_code(codehash32: u64) -> u64 { return bk_state_code(codehash32); }
@span(addr20, 20, code, code_len) fn state_set_code(addr20: u64, code: u64, code_len: u64) -> u64 { return bk_state_set_code(addr20, code, code_len); }
@span(addr20, 20, out32, 32) fn state_config_commitment(addr20: u64, out32: u64) -> u64 { pft_a(67, addr20); return bk_state_config_commitment(addr20, out32); }
@span(addr20, 20, h32, 32) fn state_set_config_commitment(addr20: u64, h32: u64) -> u64 { return bk_state_set_config_commitment(addr20, h32); }
@span(addr20, 20) fn state_exists(addr20: u64) -> u64 { pft_a(69, addr20); return bk_state_exists(addr20); }
@span(addr20, 20) fn state_has_storage(addr20: u64) -> u64 { pft_a(72, addr20); return bk_state_has_storage(addr20); }
@span(addr20, 20) fn state_destroy(addr20: u64) -> u64 { return bk_state_destroy(addr20); }
