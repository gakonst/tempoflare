// refck_xein: a bounded refinement check of xe's intake and admission
// (src-tl/xe/xe_in.tl, xe_fe.tl, xe_adm.tl) against the node's own view of
// each transaction at the head it is staged and admitted for. Built by
// tests/xe/refck_xein.sh from a STATE_FILES=xe validator's source (every
// engine and node function here is the one the validator links), with the
// validator's main renamed and this file appended: one process plays the
// leader (xin_pub_facts, xin_lhead), front worker 0 (xin_take_facts,
// xe_fe_stage, xin_fw_flush onto the real F->A ring and arena) and
// admission's own process (xin_ahead, xin_drain1 over that ring, its seams
// reading the leader's caches), switching the ring role between them.
//
// The reference R: the head (env set, chain id, fork, timestamp, gas limit,
// number), the gas table of the head's fork (gas_set_fork(FORK_OSAKA,
// na_tempo(hf)), computed once and kept apart from the engine's gp_tab),
// the transactions the node holds pending (pl_admit's pool: what xe
// admitted plus what today's path took) and the ones included (seen until
// valid_before). Per transaction (decoded once by the node's codec, dec_tx,
// sender by recover_sender): its hot kind (af_shape plus hd_ft_admit's
// call shape at the head's chain id), its fields, its intrinsic gas
// (tp_aa_intrinsic_t under the head's table with hd_prim_sig_gas, plus
// HD_EXP_GAS, against the EIP-7623 floor gtx + gfloor * tokens, tokens by
// hd_ft_tokens) and its acceptance at a head (af_hchk with the head's
// chain, gas limit, timestamp and table).
//
// abs: the engine's whole intake state read back: the facts page (what the
// workers will stage with), worker 0's taken facts (xe_fe_cfg's), every
// staged record (xe_fe's staging area), every record on the F->A ring,
// every pooled record (xe_adm_rec) and the pool's count, the forward and
// mempool tables only through admission's verdicts. After every step:
//   facts      a published page (version even, nonzero) holds the head's
//              chain id and its fork's gtx, gzero, gfloor; none before the
//              head has a chain id
//   cfg        the worker's taken facts are the head's (or none)
//   stage      a staged record is hot exactly as the reference's kind, with
//              its fields and intrinsic gas
//   ring       a published record also with its hash, sender, replay hash
//              and seen slot
//   verdict    admitted only what the reference accepts at admission's head
//              and does not hold already; "already known" only what it
//              holds; "already included" only what it included (in its
//              window); every other refusal goes to today's path, which is
//              the reference itself
//   pool       every pooled record still its transaction's, the pool's count
//              the admitted refs'
//
// Steps (one letter each in failure lines):
//   E  the head env gets its chain id (imp_env: chain, fork, timestamp,
//      gas limit, number)
//   G  the gas table set (gas_set_fork, as hd_aa does at its head)
//   L  the leader's step: xin_pub_facts, xin_lhead (in xin_lstep's order),
//      and the mempool table of what today's path took (xin_mfeed's put)
//   T  every transaction of the alphabet arrives at worker 0 (xin_fw_try's
//      calls: xin_take_facts, xe_fe_stage, the hot check; else today's path)
//   F  the worker's flush (xin_fw_flush: xe_fe_batch, the ring and arena)
//   A  admission's pass (xin_ahead, xin_drain1(0))
//   H  a new head (timestamp + RFXI_DT, number + 1)
//   N  a block finalized (families and random runs only): the pooled refs'
//      seen values put and freed (xin_fins's put, xe_adm_fin)
//
// usage: refck_xein MODE ARG...
//   x D       exhaustive: every sequence of D steps over E G L T F A H, E
//             and G at most once each (one-shot node events), from a fresh
//             state; checked after every step
//   b B       family "blocks": E G L, then B blocks of T F A N H L, the
//             alphabet signed again each block (fresh valid_before), so the
//             ring, arena, pool and tables wrap and churn
//   r S N L   random: N runs of L steps over E G L T F A H N from seed S
//             (tested, not exhaustive)
//   d 0       the alphabet: each transaction's bytes and reference view
// "c 9" (not a canary) traces each step's letter as it runs.
// canaries (each must fail): add "c K" after the arguments: K 1 the facts
// page's gtx bumped after each leader step, 2 a staged record's intrinsic
// gas one less, 3 one admitted ref dropped from the pool, 4 the reference's
// table from FORK_CANCUN (no EIP-7623 floor). The word "cap" signs template
// 7 with a gas limit over the per-transaction cap (30,000,001), under the
// block's 500,000,000: the node's pl_admit (af_hchk, hd_aa's
// validate_tx_gas_limit_cap) refuses it, and so must admission (xin_lhead
// publishes gp(GP_TX_GAS_CAP) with the head, xin_ahead caps at the lower
// of it and the block's gas limit, xin_gcap).
// Prints "refck_xein ok ..." (exit 0) or "refck_xein: FAIL <check> ..."
// lines and "refck_xein: FAILED ..." (exit 1).

const RFXI_K = 13;              // transactions in the alphabet
const RFXI_RAW = 512;           // a raw transaction's room
const RFXI_REQ = 2048;          // a request's room
const RFXI_PAY = 512;           // a signing payload's room
const RFXI_CHAIN = 1337;
const RFXI_OCHAIN = 1338;
const RFXI_T0 = 1795684700;     // the first head's timestamp
const RFXI_DT = 100;            // a new head's step (s): windows cross within a few
const RFXI_GL = 500000000;      // the head's block gas limit
const RFXI_HF = 18;             // Hardfork.T14
const RFXI_MAXF = 20000000000;  // max fee per gas (the base fee is 0)
const RFXI_QM = 8191;           // the publish queue's mask (positions -> tx)
const RFXI_SEQ = 64;            // steps a sequence holds at most (printed)

// The alphabet's templates, one row of ten digits each: kind (1 transfer,
// 2 memo), gas (1 100000, 2 the reference's intrinsic gas exactly, 3 one
// less, 4 20000, 5 30000001: over the per-transaction cap, 6 300000),
// valid_before (0 now + 120, 1 + 250, 2 + 350), valid_after set (1: not
// hot), chain (1 another), fee token (1 AlphaUSD: not hot), amount (1 16
// nonzero bytes), recipient (1 20 nonzero bytes), memo (1 nonzero), key.
var rfxi_tpl: [u8; 144] = "1100000000|1600001100|2100000010|2100001101|1200000000|1300000011|1400000000|1500000011|1110001000|1120000011|1101000000|1100100001|1100010000|";

@trusted("test driver: template i's field f (a digit)") fn rfxi_tf(i: u64, f: u64) -> u64 {
    if i >= RFXI_K || f >= 10 {
        return 0;
    }
    return rfxi_tpl[11 * i + f] - '0';
}

// the alphabet's bytes
var rfxi_raw: [u8; 6656];       // RFXI_K * RFXI_RAW
var rfxi_rawn: [u64; 13];
var rfxi_req: [u8; 26624];      // RFXI_K * RFXI_REQ
var rfxi_reqn: [u64; 13];
var rfxi_pay: [u8; 6656];       // RFXI_K * RFXI_PAY: the signing payloads (0x76 || list)
var rfxi_payn: [u64; 13];
var rfxi_vb: [u64; 13];         // the valid_before each was signed with
var rfxi_gas: [u64; 13];        // its gas limit

// the reference's view of each (from the node's decode)
var rfxi_rt: [u64; 13];         // its pool slot (decoded), POOL when it did not decode
var rfxi_rkind: [u64; 13];      // hot kind at our chain (0: not hot)
var rfxi_rtok: [u64; 13];       // calldata tokens
var rfxi_rsg: [u64; 13];        // signature gas
var rfxi_rig: [u64; 13];        // intrinsic gas under the head's table (max with the floor)
var rfxi_rgl: [u64; 13];
var rfxi_rvb: [u64; 13];
var rfxi_rva: [u64; 13];
var rfxi_rmf: [u64; 13];
var rfxi_rpr: [u64; 13];
var rfxi_ramt: [u64; 26];
var rfxi_rcdo: [u64; 13];       // the calldata's offset in the raw bytes
var rfxi_rsnd: [u8; 416];       // 13 * 32: sender
var rfxi_rto: [u8; 416];        // recipient
var rfxi_rtkn: [u8; 416];       // the call's target (the token)
var rfxi_rhash: [u8; 416];
var rfxi_rrep: [u8; 416];       // replay hash: keccak(payload || sender)
var rfxi_rseen: [u8; 416];      // its seen slot: af_map(replay, 1)
var rfxi_rok: [u64; 13];        // 1: sender recovered (direct secp)

// the head's table (the reference)
var rfxi_gtx: u64;
var rfxi_gz: u64;
var rfxi_gf: u64;
var rfxi_gcap: u64;

// the reference state
var rfxi_env: u64;              // 1 once the head has its chain id
var rfxi_ts: u64;
var rfxi_num: u64;
var rfxi_pool: [u64; 13];       // 1 xe pooled, 2 today's path pooled
var rfxi_seen: [u64; 13];       // included: its valid_before (0: not)
var rfxi_mfp: [u64; 13];        // today's path took it, the leader not yet stepped
var rfxi_ref: [u64; 13];        // its xe pool ref (when rfxi_pool 1)

// the engine model's bookkeeping
var rfxi_stx: [u64; 256];       // staging slot -> tx
var rfxi_pq: [u64; 8192];       // ring position -> tx
var rfxi_ppos: u64;             // positions published
var rfxi_apos: u64;             // positions admission drained
var rfxi_pool0: u64;            // xe_adm_pooled() at start

// the run
var rfxi_mode: u64;
var rfxi_cap: u64;             // 1 ("cap"): template 7 over the per-transaction gas cap (else 100000)
var rfxi_canary: u64;
var rfxi_seq: [u64; 64];        // the steps so far (letters)
var rfxi_sn: u64;
var rfxi_bad: u64;              // failures
var rfxi_kinds: [u64; 32];      // failures by check
var rfxi_printed: u64;
var rfxi_nseq: u64;
var rfxi_nstep: u64;
var rfxi_nchk: u64;
var rfxi_nadm: u64;
var rfxi_ntoday: u64;
var rfxi_nstaged: u64;
var rfxi_rng: u64;
var rfxi_tsb: [u8; 16];
var rfxi_dg: [u64; 16];

var rfxi_arg: [u8; 32];
var rfxi_key: [u8; 32];
var rfxi_hash: [u8; 32];
var rfxi_sig: [u8; 72];
var rfxi_cd: [u8; 128];         // calldata
var rfxi_p: [u8; 1024];         // the fields' payload
var rfxi_c: [u8; 256];          // a call
var rfxi_tb: [u8; 2080];        // the reference decode's buffer
var rfxi_hb: [u8; 2048];        // scratch
var rfxi_tgt: [u8; 32];         // tp_aa_intrinsic_t's targets (one call)
var rfxi_cre: [u8; 8];          // and creates
var rfxi_refs: [u8; 64];        // refs to free (u32 each)
var rfxi_q4: [u8; 8];
var rfxi_gsave: [u64; 64];

var rfxi_letters: [u8; 16] = "EGLTFAHN";
var rfxi_m_fail: [u8; 24] = "refck_xein: FAIL ";
var rfxi_m_names: [u8; 512] = "facts|cfg|stage-hot|stage-kind|stage-igas|stage-field|ring-hot|ring-igas|ring-field|ring-sender|ring-replay|admit-unaccepted|admit-known|admit-igas|admit-field|dup-unknown|incl-unseen|pool-field|pool-count|flush-partial|setup|ref|";
var rfxi_m_tx: [u8; 8] = " tx=";
var rfxi_m_got: [u8; 8] = " got=";
var rfxi_m_ref: [u8; 8] = " ref=";
var rfxi_m_at: [u8; 8] = " at ";
var rfxi_m_ok: [u8; 24] = "refck_xein ok mode=";
var rfxi_m_fd: [u8; 32] = "refck_xein: FAILED mode=";
var rfxi_m_s1: [u8; 16] = " sequences=";
var rfxi_m_s2: [u8; 16] = " steps=";
var rfxi_m_s3: [u8; 16] = " checks=";
var rfxi_m_s4: [u8; 16] = " staged=";
var rfxi_m_s5: [u8; 16] = " admitted=";
var rfxi_m_s6: [u8; 16] = " today=";
var rfxi_m_s7: [u8; 16] = " failures=";
var rfxi_m_s8: [u8; 16] = " ms=";
var rfxi_m_s9: [u8; 16] = " canary=";
var rfxi_m_s10: [u8; 16] = " ig0=";
var rfxi_hexd: [u8; 16] = "0123456789abcdef";
var rfxi_h0: [u8; 96] = "POST / HTTP/1.1\r\ncontent-type: application/json\r\ncontent-length: ";
var rfxi_b0: [u8; 64] = "{\"method\":\"eth_sendRawTransaction\",\"params\":[\"0x";
var rfxi_b1: [u8; 32] = "\"],\"id\":1,\"jsonrpc\":\"2.0\"}";

// ---- output ----------------------------------------------------------------------

@trusted("test driver: prints the NUL-terminated bytes at s, at most n") fn rfxi_puts(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && load8(s + i) != 0 fuel 4096 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

// check k's name (the k-th word of rfxi_m_names)
@trusted("test driver: reads the names table") fn rfxi_name(k: u64) -> u64 {
    let s = bufaddr(rfxi_m_names);
    let i = 0;
    let w = 0;
    while i < 512 && w < k fuel 512 {
        if load8(s + i) == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 512 && load8(s + i) != '|' && load8(s + i) != 0 fuel 512 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: the steps so far") fn rfxi_putseq() -> u64 {
    let i = 0;
    while i < rfxi_sn && i < RFXI_SEQ fuel RFXI_SEQ {
        put(rfxi_letters[rfxi_seq[i] & 7]);
        i = i + 1;
    }
    return 0;
}

// A failed check k of tx i: counted, and printed the first time its kind
// fails (at most 24 lines in all).
@trusted("test driver: output") fn rfxi_fail(k: u64, i: u64, got: u64, want: u64) -> u64 {
    rfxi_bad = wadd(rfxi_bad, 1);
    let kk = k & 31;
    rfxi_kinds[kk] = wadd(rfxi_kinds[kk], 1);
    if rfxi_kinds[kk] > 1 || rfxi_printed >= 24 {
        return 0;
    }
    rfxi_printed = wadd(rfxi_printed, 1);
    rfxi_puts(bufaddr(rfxi_m_fail), 24);
    rfxi_name(kk);
    rfxi_puts(bufaddr(rfxi_m_tx), 8);
    put_num(i);
    rfxi_puts(bufaddr(rfxi_m_got), 8);
    put_num(got);
    rfxi_puts(bufaddr(rfxi_m_ref), 8);
    put_num(want);
    rfxi_puts(bufaddr(rfxi_m_at), 8);
    rfxi_putseq();
    put(10);
    flush();
    return 0;
}

// ---- arguments and time ------------------------------------------------------------

@trusted("test driver: argv into the 32-byte rfxi_arg") fn rfxi_argv(i: u64) -> u64 {
    return argv(i, rfxi_arg, 0, 30);
}

@trusted("test driver: a decimal argument") fn rfxi_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = rfxi_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 30 fuel 30 {
        let c = rfxi_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

@trusted("test driver: the first byte of argument i") fn rfxi_arg0(i: u64) -> u64 {
    if argc() <= i {
        return 0;
    }
    rfxi_argv(i);
    return rfxi_arg[0];
}

@trusted("test driver: clock_gettime(CLOCK_MONOTONIC) into rfxi_tsb") fn rfxi_ms() -> u64 {
    syscall6(228, 1, bufaddr(rfxi_tsb), 0, 0, 0, 0);
    let p = bufaddr(rfxi_tsb);
    return wadd(wmul(load64(p), 1000), load64(p + 8) / 1000000);
}

@trusted("test driver: splitmix") fn rfxi_rand() -> u64 {
    rfxi_rng = wadd(rfxi_rng, 0x9e3779b97f4a7c15);
    let z = rfxi_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// ---- RLP for the alphabet ------------------------------------------------------------

var rfxi_o: u64;                // the writer's position in its buffer

@trusted("test driver: one byte at b + rfxi_o (callers size b)") fn rfxi_w8(b: u64, v: u64) -> u64 {
    store8(b + rfxi_o, v & 255);
    rfxi_o = wadd(rfxi_o, 1);
    return 0;
}

@trusted("test driver: n bytes") fn rfxi_wn(b: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        rfxi_w8(b, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// an RLP integer (canonical, at most 8 bytes)
@trusted("test driver: rlp") fn rfxi_wint(b: u64, v: u64) -> u64 {
    if v == 0 {
        return rfxi_w8(b, 0x80);
    }
    if v < 128 {
        return rfxi_w8(b, v);
    }
    let n = 0;
    let x = v;
    while x != 0 fuel 9 {
        n = n + 1;
        x = x >> 8;
    }
    rfxi_w8(b, 0x80 + n);
    while n > 0 fuel 9 {
        n = n - 1;
        rfxi_w8(b, (v >> (8 * n)) & 255);
    }
    return 0;
}

// a string's header and bytes
@trusted("test driver: rlp") fn rfxi_wstr(b: u64, s: u64, n: u64) -> u64 {
    if n == 1 && load8(s) < 128 {
        return rfxi_w8(b, load8(s));
    }
    if n < 56 {
        rfxi_w8(b, 0x80 + n);
    } else if n < 256 {
        rfxi_w8(b, 0xb8);
        rfxi_w8(b, n);
    } else {
        rfxi_w8(b, 0xb9);
        rfxi_w8(b, n >> 8);
        rfxi_w8(b, n & 255);
    }
    return rfxi_wn(b, s, n);
}

// a list's header (payload n bytes)
@trusted("test driver: rlp") fn rfxi_wlist(b: u64, n: u64) -> u64 {
    if n < 56 {
        return rfxi_w8(b, 0xc0 + n);
    }
    if n < 256 {
        rfxi_w8(b, 0xf8);
        return rfxi_w8(b, n);
    }
    rfxi_w8(b, 0xf9);
    rfxi_w8(b, n >> 8);
    return rfxi_w8(b, n & 255);
}

// a list header's length
@trusted("test driver: rlp") fn rfxi_lhl(n: u64) -> u64 {
    if n < 56 {
        return 1;
    }
    if n < 256 {
        return 2;
    }
    return 3;
}

// template i's calldata into rfxi_cd: its length
@trusted("test driver: rfxi_cd holds 128 bytes") fn rfxi_calldata(i: u64) -> u64 {
    let c = bufaddr(rfxi_cd);
    let k = 0;
    while k < 128 fuel 128 {
        store8(c + k, 0);
        k = k + 1;
    }
    let n = 68;
    if rfxi_tf(i, 0) == 2 {
        n = 100;
        store8(c, 0x95);
        store8(c + 1, 0x77);
        store8(c + 2, 0x7d);
        store8(c + 3, 0x59);
    } else {
        store8(c, 0xa9);
        store8(c + 1, 0x05);
        store8(c + 2, 0x9c);
        store8(c + 3, 0xbb);
    }
    // recipient: bytes 16..36 (0: two nonzero bytes, 1: all nonzero)
    if rfxi_tf(i, 7) == 0 {
        store8(c + 34, 0x12);
        store8(c + 35, 0x30 + i);
    } else {
        k = 0;
        while k < 20 fuel 20 {
            store8(c + 16 + k, 0x11 + 7 * k + i);
            k = k + 1;
        }
    }
    // amount: bytes 52..68 (0: 1, 1: 16 nonzero bytes)
    if rfxi_tf(i, 6) == 0 {
        store8(c + 67, 1);
    } else {
        k = 0;
        while k < 16 fuel 16 {
            store8(c + 52 + k, 0x21 + k);
            k = k + 1;
        }
    }
    if n == 100 && rfxi_tf(i, 8) == 1 {
        k = 0;
        while k < 32 fuel 32 {
            store8(c + 68 + k, 0x41 + k);
            k = k + 1;
        }
    }
    return n;
}

// the reference's intrinsic gas (max with the floor) of calldata cd[0..n]
// under the table set now (gp): tp_aa_intrinsic_t with signature gas sg and
// one call to rfxi_tgt, the expiring nonce's gas, and the EIP-7623 floor
@trusted("test driver: the node's intrinsic gas over one call") fn rfxi_intr(cd: u64, n: u64, sg: u64) -> u64 {
    let tok = hd_ft_tokens(cd, n);
    store8(bufaddr(rfxi_cre), 0);
    let g = tp_aa_intrinsic_t(sg, bufaddr(rfxi_tgt), bufaddr(rfxi_cre), 1, 0, 0, 0, tok);
    let need = wadd(g, HD_EXP_GAS);
    let fl = 0;
    if gp(GP_TX_FLOOR_PER_TOKEN) != 0 {
        fl = wadd(gp(GP_TX), wmul(gp(GP_TX_FLOOR_PER_TOKEN), tok));
    }
    if fl > need {
        return fl;
    }
    return need;
}

// the engine's gas table saved, the reference's set (the head's fork, or
// FORK_CANCUN for canary 4)
@trusted("test driver: the gas table") fn rfxi_tab_on() -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        rfxi_gsave[i] = gp_tab[i];
        i = i + 1;
    }
    gas_ver = 0;
    if rfxi_canary == 4 {
        gas_set_fork(FORK_CANCUN, na_tempo(Hardfork.T14));
    } else {
        gas_set_fork(FORK_OSAKA, na_tempo(Hardfork.T14));
    }
    return 0;
}

// and the engine's back (gas_ver 0: its next gas_set_fork sets it in full)
@trusted("test driver: the gas table") fn rfxi_tab_off() -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        gp_tab[i] = rfxi_gsave[i];
        i = i + 1;
    }
    gas_ver = 0;
    return 0;
}

// template i signed with valid_before vb into rfxi_raw / rfxi_req / rfxi_pay
@trusted("test driver: builds and signs one transaction") fn rfxi_build(i: u64, vb: u64) -> u64 {
    let cn = rfxi_calldata(i);
    let cd = bufaddr(rfxi_cd);
    let tok = bufaddr(rfxi_hb);
    let k = 0;
    while k < 32 fuel 32 {
        store8(tok + k, 0);
        k = k + 1;
    }
    store8(tok, 0x20);
    store8(tok + 1, 0xc0);
    store8(tok + 19, 1);              // the call's target: AlphaUSD, a TIP-20
    // the gas limit
    let g = 100000;
    let code = rfxi_tf(i, 1);
    if code == 2 || code == 3 {
        rfxi_tab_on();
        hd_zero(bufaddr(rfxi_tgt), 32);
        hd_copy(bufaddr(rfxi_tgt) + 12, tok, 20);
        let need = rfxi_intr(cd, cn, 0);
        rfxi_tab_off();
        g = need;
        if code == 3 {
            g = need - 1;
        }
    } else if code == 4 {
        g = 20000;
    } else if code == 5 && rfxi_cap == 1 {
        g = 30000001;
    } else if code == 6 {
        g = 300000;
    }
    rfxi_gas[i] = g;
    rfxi_vb[i] = vb;
    // the call: [to, value, input]
    let cb = bufaddr(rfxi_c);
    rfxi_o = 0;
    rfxi_wstr(cb, tok, 20);
    rfxi_w8(cb, 0x80);
    rfxi_wstr(cb, cd, cn);
    let cl = rfxi_o;
    // fields 0..13
    let p = bufaddr(rfxi_p);
    rfxi_o = 0;
    let ch = RFXI_CHAIN;
    if rfxi_tf(i, 4) == 1 {
        ch = RFXI_OCHAIN;
    }
    rfxi_wint(p, ch);
    rfxi_wint(p, 1000000000);           // priority fee
    rfxi_wint(p, RFXI_MAXF);
    rfxi_wint(p, g);
    rfxi_wlist(p, cl + rfxi_lhl(cl));     // calls: [call]
    rfxi_wlist(p, cl);
    rfxi_wn(p, cb, cl);
    rfxi_w8(p, 0xc0);                   // access list
    rfxi_w8(p, 0xa0);                   // nonce key 2^256 - 1
    k = 0;
    while k < 32 fuel 32 {
        rfxi_w8(p, 0xff);
        k = k + 1;
    }
    rfxi_wint(p, 0);                    // nonce
    rfxi_wint(p, vb);
    let va = 0;
    if rfxi_tf(i, 3) == 1 {
        va = RFXI_T0;
    }
    rfxi_wint(p, va);
    // fee token: pathUSD, or AlphaUSD
    store8(tok + 19, rfxi_tf(i, 5));
    rfxi_wstr(p, tok, 20);
    rfxi_w8(p, 0x80);                   // fee payer signature: none
    rfxi_w8(p, 0xc0);                   // authorization list
    let pl = rfxi_o;
    // the signing payload: 0x76 || list(fields)
    let sp = bufaddr(rfxi_pay) + i * RFXI_PAY;
    rfxi_o = 0;
    rfxi_w8(sp, 0x76);
    rfxi_wlist(sp, pl);
    rfxi_wn(sp, p, pl);
    rfxi_payn[i] = rfxi_o;
    keccak256(sp, rfxi_o, bufaddr(rfxi_hash));
    let key = bufaddr(rfxi_key);
    k = 0;
    while k < 32 fuel 32 {
        store8(key + k, 0);
        k = k + 1;
    }
    store8(key, 0x3c);
    store8(key + 31, 7 + rfxi_tf(i, 9));
    let sig = bufaddr(rfxi_sig);
    if sign_hash(bufaddr(rfxi_hash), key, sig) != 0 {
        rfxi_fail(20, i, 1, 0);
        return 0;
    }
    store8(sig + 64, 27 + (load8(sig + 64) & 1));
    // the raw transaction: 0x76 || list(fields, signature)
    let rw = bufaddr(rfxi_raw) + i * RFXI_RAW;
    rfxi_o = 0;
    rfxi_w8(rw, 0x76);
    rfxi_wlist(rw, pl + 67);
    rfxi_wn(rw, p, pl);
    rfxi_wstr(rw, sig, 65);
    let rn = rfxi_o;
    rfxi_rawn[i] = rn;
    // its request: the body (the raw bytes in hex), then head and body
    let hb = bufaddr(rfxi_hb);
    rfxi_o = 0;
    rfxi_wn(hb, bufaddr(rfxi_b0), 48);
    k = 0;
    while k < rn fuel RFXI_RAW {
        let x = load8(rw + k);
        rfxi_w8(hb, rfxi_hexd[x >> 4]);
        rfxi_w8(hb, rfxi_hexd[x & 15]);
        k = k + 1;
    }
    rfxi_wn(hb, bufaddr(rfxi_b1), 26);
    let bl = rfxi_o;
    let rq = bufaddr(rfxi_req) + i * RFXI_REQ;
    rfxi_o = 0;
    rfxi_wn(rq, bufaddr(rfxi_h0), 65);
    let d = 1000;
    let started = 0;
    while d > 0 fuel 5 {
        let dig = (bl / d) % 10;
        if dig != 0 || started == 1 || d == 1 {
            rfxi_w8(rq, '0' + dig);
            started = 1;
        }
        d = d / 10;
    }
    rfxi_w8(rq, 13);
    rfxi_w8(rq, 10);
    rfxi_w8(rq, 13);
    rfxi_w8(rq, 10);
    rfxi_wn(rq, hb, bl);
    rfxi_reqn[i] = rfxi_o;
    return 0;
}

// ---- the reference's view of each transaction ----------------------------------------

// template i's raw bytes decoded by the node's codec (dec_tx under
// pl_decode's string head, as drivers/xe_intake.tl's xit_refdec): its pool
// slot, or POOL
@trusted("test driver: the node's decode") @grant(decode) fn rfxi_refdec(i: u64) -> u64 {
    let raw = bufaddr(rfxi_raw) + i * RFXI_RAW;
    let m = rfxi_rawn[i];
    let tb = bufaddr(rfxi_tb);
    if m < 2 || m > RFXI_RAW {
        return POOL;
    }
    hd_copy(tb + 16, raw, m);
    let s = 15;
    if m <= 55 {
        store8(tb + 15, 0x80 + m);
    } else if m < 256 {
        store8(tb + 14, 0xb8);
        store8(tb + 15, m);
        s = 14;
    } else {
        store8(tb + 13, 0xb9);
        store8(tb + 14, (m >> 8) & 255);
        store8(tb + 15, m & 255);
        s = 13;
    }
    let tot = m + 16 - s;
    let t = pool_alloc(1);
    if t >= POOL {
        return POOL;
    }
    codec_err = 0;
    if dec_tx(DEC_DEP, t, tb + s, tot) != 0 {
        return POOL;
    }
    return t;
}

// The hot kind of decoded tx t at chain ch (drivers/xe_intake.tl
// xit_hot_ref: af_shape, the chain id, valid_after 0, hd_ft_admit's call,
// the recipient's and amount's widths, not virtual): 0 not hot.
@trusted("test driver: the node's classification") fn rfxi_hot_ref(t: u64, ch: u64) -> u64 {
    if t >= POOL || af_shape(t) == 0 {
        return 0;
    }
    let s = pool_v(t);
    if pool_v(fld(s, 0)) != ch || pool_v(fld(s, 9)) != 0 {
        return 0;
    }
    let c = fld(fld(s, 4), 0);
    let tf = fld(c, 0);
    let df = fld(c, 2);
    let dl = pool_l(df);
    if pool_l(tf) != 20 || (dl != 68 && dl != 100) {
        return 0;
    }
    if hd_is_tip20(pool_span(tf, 20)) == 0 {
        return 0;
    }
    let dp = pool_span(df, dl);
    let sel = hd_get32be(dp);
    let kind = 0;
    if dl == 68 && sel == 0xa9059cbb {
        kind = XR_K_TRANSFER;
    } else if dl == 100 && sel == 0x95777d59 {
        kind = XR_K_MEMO;
    } else {
        return 0;
    }
    if hd_iszero(dp + 4, 12) == 0 || hd_iszero(dp + 36, 16) == 0 {
        return 0;
    }
    if np_is_virtual(dp + 16) == 1 {
        return 0;
    }
    return kind;
}

// template i's reference view (its bytes built): decode, sender, kind,
// fields, intrinsic gas under the head's table, replay hash and seen slot
@trusted("test driver: the reference's view of one transaction") @grant(decode) fn rfxi_refview(i: u64) -> u64 {
    let raw = bufaddr(rfxi_raw) + i * RFXI_RAW;
    let m = rfxi_rawn[i];
    keccak256(raw, m, bufaddr(rfxi_rhash) + 32 * i);
    rfxi_rkind[i] = 0;
    rfxi_rig[i] = 0;
    rfxi_rok[i] = 0;
    rs_pool_mark();
    let t = rfxi_refdec(i);
    rfxi_rt[i] = t;
    if t >= POOL {
        rs_pool_release();
        rfxi_fail(21, i, 0, 1);
        return 0;
    }
    let snd = bufaddr(rfxi_rsnd) + 32 * i;
    hd_zero(snd, 32);
    if tx_direct_secp(t) == 1 && recover_sender(t, snd) == 0 {
        rfxi_rok[i] = 1;
    }
    let s = pool_v(t);
    rfxi_rgl[i] = pool_v(fld(s, 3));
    rfxi_rvb[i] = pool_v(fld(s, 8));
    rfxi_rva[i] = pool_v(fld(s, 9));
    let fp = fld(s, 1);
    let fm = fld(s, 2);
    rfxi_rpr[i] = np_be(pool_span(fp, pool_l(fp)), pool_l(fp));
    rfxi_rmf[i] = np_be(pool_span(fm, pool_l(fm)), pool_l(fm));
    // the signature's gas (hd_aa's: sig_parse, hd_prim_sig_gas)
    let f = fld(s, T_SIG);
    let fl = pool_l(f);
    rfxi_rsg[i] = 0;
    if sig_parse(DEC_DEP, pool_span(f, fl), fl, SigMode.Tempo) == 0 {
        rfxi_rsg[i] = hd_prim_sig_gas();
    }
    let c = fld(fld(s, 4), 0);
    let df = fld(c, 2);
    let dl = pool_l(df);
    let dp = pool_span(df, dl);
    rfxi_rcdo[i] = wsub(dp, bufaddr(rfxi_tb) + 16);
    rfxi_rtok[i] = hd_ft_tokens(dp, dl);
    hd_zero(bufaddr(rfxi_rtkn) + 32 * i, 32);
    hd_copy(bufaddr(rfxi_rtkn) + 32 * i, pool_span(fld(c, 0), 20), 20);
    if dl >= 68 {
        rfxi_ramt[2 * i] = mem_get_be64(dp + 60);
        rfxi_ramt[2 * i + 1] = mem_get_be64(dp + 52);
        hd_zero(bufaddr(rfxi_rto) + 32 * i, 32);
        hd_copy(bufaddr(rfxi_rto) + 32 * i, dp + 16, 20);
    }
    // its intrinsic gas under the head's table
    rfxi_tab_on();
    hd_zero(bufaddr(rfxi_tgt), 32);
    hd_copy(bufaddr(rfxi_tgt) + 12, pool_span(fld(c, 0), 20), 20);
    rfxi_rig[i] = rfxi_intr(dp, dl, rfxi_rsg[i]);
    rfxi_tab_off();
    rfxi_rkind[i] = rfxi_hot_ref(t, RFXI_CHAIN);
    // the replay hash (af_wfin: keccak(signing payload || sender)) and its
    // seen slot (af_map(replay, 1)), from the node's tx_sigenc
    if rfxi_rok[i] == 1 && tx_sigenc(t) == 0 && wp > 0 && wp <= 2000 {
        let hb = bufaddr(rfxi_hb);
        hd_copy(hb, enc_at(0, wp), wp);
        hd_copy(hb + wp, snd, 20);
        keccak256(hb, wp + 20, bufaddr(rfxi_rrep) + 32 * i);
        af_map(bufaddr(rfxi_rseen) + 32 * i, bufaddr(rfxi_rrep) + 32 * i, 32, 1);
    }
    rs_pool_release();
    return 0;
}

// The reference accepts template i at a head (chain ch, block gas limit
// glh, timestamp now): the hot path's checks the node's mempool runs
// (af_shape, af_hchk with the head's table), 1 or 0. The balance and seen
// checks are the reference state's (ample balances; rfxi_seen).
@trusted("test driver: the node's acceptance") @grant(decode) fn rfxi_accept(i: u64, ch: u64, glh: u64, now: u64) -> u64 {
    if rfxi_rkind[i] == 0 || rfxi_rok[i] == 0 {
        return 0;
    }
    // decoded again (the engine's own decodes, such as admission's
    // footprints, reuse the codec's pool)
    rs_pool_mark();
    let t = rfxi_refdec(i);
    let ok = 0;
    if t < POOL && af_shape(t) == 1 {
        ok = af_hchk(t, ch, glh, now, rfxi_gtx, rfxi_gz, rfxi_gf, rfxi_gcap);
    }
    rs_pool_release();
    return ok;
}

// ---- the engine's roles ---------------------------------------------------------------

@trusted("test driver: one process plays every role (the ring's role page)") fn rfxi_role(r: u64, x: u64) -> u64 {
    store64(xq_rp(), r);
    xin_role = x;
    return 0;
}

// ---- the checks (abs against the reference) ------------------------------------------------

@trusted("test driver") fn rfxi_eq(a: u64, b: u64, k: u64, i: u64) -> u64 {
    rfxi_nchk = wadd(rfxi_nchk, 1);
    if a != b {
        rfxi_fail(k, i, a, b);
        return 0;
    }
    return 1;
}

@trusted("test driver") fn rfxi_eqb(a: u64, b: u64, n: u64, k: u64, i: u64) -> u64 {
    rfxi_nchk = wadd(rfxi_nchk, 1);
    let j = 0;
    while j < n fuel 64 {
        if load8(a + j) != load8(b + j) {
            rfxi_fail(k, i, load8(a + j), load8(b + j));
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// The reference's step for the leader's publication (xin_pub_facts): the
// head's fact k (0 chain id, 1 gtx, 2 gzero, 3 gfloor of its fork's table),
// none (0) before the head has a chain id.
@trusted("test driver") fn rfxi_ref_facts(k: u64) -> u64 {
    if rfxi_env == 0 {
        return 0;
    }
    if k == 0 {
        return RFXI_CHAIN;
    }
    if k == 1 {
        return rfxi_gtx;
    }
    if k == 2 {
        return rfxi_gz;
    }
    return rfxi_gf;
}

// The reference's step for admission (xe_adm_one via xin_drain1): tx i
// admitted at a head (block gas limit glh, timestamp now) when the node
// accepts it there and holds it neither pending nor included: 1 or 0.
@trusted("test driver") fn rfxi_ref_admit(i: u64, glh: u64, now: u64) -> u64 {
    if i >= RFXI_K || rfxi_pool[i] != 0 || (rfxi_seen[i] != 0 && rfxi_seen[i] > now) {
        return 0;
    }
    return rfxi_accept(i, RFXI_CHAIN, glh, now);
}

// the facts page and the worker's taken facts
@trusted("test driver: reads the control page") fn rfxi_chk_facts() -> u64 {
    let c = xin_ctlp();
    let v = load64(c);
    rfxi_nchk = wadd(rfxi_nchk, 1);
    if v != 0 {
        if (v & 1) == 1 || rfxi_env == 0 {
            rfxi_fail(0, 0, v, 0);
        } else {
            rfxi_eq(load64(c + 8), rfxi_ref_facts(0), 0, 0);
            rfxi_eq(load64(c + 16), rfxi_ref_facts(1), 0, 1);
            rfxi_eq(load64(c + 24), rfxi_ref_facts(2), 0, 2);
            rfxi_eq(load64(c + 32), rfxi_ref_facts(3), 0, 3);
        }
    }
    if xfe_chain != 0 {
        rfxi_eq(xfe_chain, RFXI_CHAIN, 1, 0);
        rfxi_eq(xfe_gtx, rfxi_gtx, 1, 1);
        rfxi_eq(xfe_gzero, rfxi_gz, 1, 2);
        rfxi_eq(xfe_gfloor, rfxi_gf, 1, 3);
        rfxi_eq(xfe_gexp, HD_EXP_GAS, 1, 4);
    }
    return 0;
}

// record x of tx i: hot as the reference's kind, its fields and intrinsic
// gas (k0: 2 staged, 6 on the ring); full: also its hash, sender, replay
// hash and seen slot (after xe_fe_batch)
@trusted("test driver: reads a record") fn rfxi_chk_rec(x: u64, i: u64, k0: u64, full: u64) -> u64 {
    let fl = xr_flags(x);
    let hot = fl & XR_F_HOT;
    let kh = 2;
    let kg = 4;
    let kf = 5;
    if k0 == 6 {
        kh = 6;
        kg = 7;
        kf = 8;
    }
    if rfxi_rkind[i] == 0 {
        // the engine stages only hot records: one the reference does not
        // call hot must not be here
        rfxi_fail(kh, i, hot, 0);
        return 0;
    }
    if rfxi_eq(hot, 1, kh, i) == 0 {
        return 0;
    }
    rfxi_eq((fl >> XR_K_SHIFT) & 15, rfxi_rkind[i], 3, i);
    rfxi_eq(xr_igas(x), rfxi_rig[i], kg, i);
    rfxi_eq(xr_raw_len(x), rfxi_rawn[i], kf, i);
    rfxi_eq(load64(x + XR_GAS), rfxi_rgl[i], kf, i);
    rfxi_eq(load64(x + XR_VB), rfxi_rvb[i], kf, i);
    rfxi_eq(load64(x + XR_VA), rfxi_rva[i], kf, i);
    rfxi_eq(load64(x + XR_MAXFEE), rfxi_rmf[i], kf, i);
    rfxi_eq(load64(x + XR_PRIO), rfxi_rpr[i], kf, i);
    rfxi_eq(load64(x + XR_AMT), rfxi_ramt[2 * i], kf, i);
    rfxi_eq(load64(x + XR_AMT + 8), rfxi_ramt[2 * i + 1], kf, i);
    rfxi_eq((fl >> XR_CD_SHIFT) & 4095, rfxi_rcdo[i], kf, i);
    rfxi_eqb(x + XR_TO, bufaddr(rfxi_rto) + 32 * i, 20, kf, i);
    rfxi_eqb(x + XR_TOKEN, bufaddr(rfxi_rtkn) + 32 * i, 20, kf, i);
    if full == 1 {
        rfxi_eqb(x + XR_HASH, bufaddr(rfxi_rhash) + 32 * i, 32, 8, i);
        rfxi_eq((fl & XR_F_SENDER) >> 1, rfxi_rok[i], 9, i);
        if rfxi_rok[i] == 1 {
            rfxi_eqb(x + XR_SENDER, bufaddr(rfxi_rsnd) + 32 * i, 20, 9, i);
            rfxi_eqb(x + XR_REPLAY, bufaddr(rfxi_rrep) + 32 * i, 32, 10, i);
            rfxi_eqb(x + XR_SEEN, bufaddr(rfxi_rseen) + 32 * i, 32, 10, i);
        }
    }
    return 0;
}

// a pooled record (ref) of tx i: still its transaction's, with the
// reference's intrinsic gas
@trusted("test driver: reads the pool") fn rfxi_chk_pooled(i: u64, ref: u64) -> u64 {
    let d = xe_adm_rec(ref);
    if (xr_flags(d) & XR_F_ADMIT) == 0 {
        rfxi_fail(17, i, xr_flags(d), XR_F_ADMIT);
        return 0;
    }
    rfxi_eqb(d + XR_HASH, bufaddr(rfxi_rhash) + 32 * i, 32, 17, i);
    rfxi_eq(xr_igas(d), rfxi_rig[i], 13, i);
    rfxi_eq(load64(d + XR_GAS), rfxi_rgl[i], 14, i);
    rfxi_eq(load64(d + XR_VB), rfxi_rvb[i], 14, i);
    rfxi_eq(load64(d + XR_MAXFEE), rfxi_rmf[i], 14, i);
    rfxi_eqb(d + XR_SENDER, bufaddr(rfxi_rsnd) + 32 * i, 20, 14, i);
    rfxi_eqb(d + XR_REPLAY, bufaddr(rfxi_rrep) + 32 * i, 32, 14, i);
    return 0;
}

// abs, checked after every step: the intake's whole state (the facts page,
// the worker's taken facts, the staged records, the ring's undrained
// records, the pool) read back and compared with the reference's
@trusted("test driver: abs over the intake's state") fn rfxi_abs_intake() -> u64 {
    rfxi_chk_facts();
    let n = xe_fe_count();
    let j = 0;
    while j < n && j < 256 fuel 256 {
        if rfxi_canary == 2 && j == 0 && rfxi_sn > 0 && rfxi_seq[rfxi_sn - 1] == 3 {
            // canary: a staged record's intrinsic gas one less
            let x0 = xe_fe_rec(0);
            xr_set_len(x0, xr_raw_len(x0), wsub(xr_igas(x0), 1));
        }
        rfxi_chk_rec(xe_fe_rec(j), rfxi_stx[j], 2, 0);
        j = j + 1;
    }
    let p = rfxi_apos;
    while p < rfxi_ppos fuel 8192 {
        rfxi_chk_rec(xin_ent(p), rfxi_pq[p & RFXI_QM], 6, 1);
        p = p + 1;
    }
    let np = 0;
    let i = 0;
    while i < RFXI_K fuel RFXI_K {
        if rfxi_pool[i] == 1 {
            np = np + 1;
            rfxi_chk_pooled(i, rfxi_ref[i]);
        }
        i = i + 1;
    }
    rfxi_eq(wsub(xe_adm_pooled(), rfxi_pool0), np, 18, 0);
    return 0;
}

// ---- today's path (the reference itself) ---------------------------------------------------

// tx i decided by today's path (pl_admit at the node's head): pooled when
// the reference accepts it and holds it neither pending nor included
@trusted("test driver") fn rfxi_today(i: u64) -> u64 {
    rfxi_ntoday = wadd(rfxi_ntoday, 1);
    if rfxi_env == 0 || rfxi_pool[i] != 0 {
        return 0;
    }
    if rfxi_seen[i] != 0 && rfxi_seen[i] > rfxi_ts {
        return 0;
    }
    if rfxi_accept(i, RFXI_CHAIN, RFXI_GL, rfxi_ts) == 1 {
        rfxi_pool[i] = 2;
        rfxi_mfp[i] = 1;
    }
    return 0;
}

// ---- the steps ----------------------------------------------------------------------------

// E: the head env gets its chain id
@trusted("test driver: the head env") fn rfxi_s_env() -> u64 {
    let e = imp_env_m();
    store64(e + BE_CHAIN_ID, RFXI_CHAIN);
    store64(e + BE_HARDFORK, RFXI_HF);
    store64(e + BE_TIMESTAMP, RFXI_T0);
    store64(e + BE_GAS_LIMIT, RFXI_GL);
    store64(e + BE_NUMBER, 1);
    rfxi_env = 1;
    rfxi_ts = RFXI_T0;
    rfxi_num = 1;
    return 0;
}

// G: the gas table set at the head's fork (hd_aa's call)
@trusted("test driver") fn rfxi_s_gas() -> u64 {
    gas_set_fork(FORK_OSAKA, na_tempo(Hardfork.T14));
    return 0;
}

// L: the leader's step (xin_lstep's order: the facts, the head), and the
// mempool table of what today's path took (xin_mfeed's put)
@trusted("test driver: the leader") fn rfxi_s_leader() -> u64 {
    rfxi_role(XIN_RA, 1);
    xin_pub_facts();
    if rfxi_canary == 1 {
        let c = xin_ctlp();
        if load64(c) != 0 {
            store64(c + 16, wadd(load64(c + 16), 1));
        }
    }
    xin_lhead();
    if rfxi_num != 0 {
        rfxi_balances(rfxi_num);
    }
    let ts = xin_lts();
    let i = 0;
    while i < RFXI_K fuel RFXI_K {
        if rfxi_mfp[i] == 1 {
            rfxi_mfp[i] = 0;
            xsn_kv_put(XSN_T_MP, bufaddr(rfxi_rhash) + 32 * i, wadd(ts, XSN_MPT), ts);
        }
        i = i + 1;
    }
    return 0;
}

// F: the worker's flush onto the ring
@trusted("test driver: the front worker") fn rfxi_s_flush() -> u64 {
    rfxi_role(XIN_RF, 2);
    let n = xe_fe_count();
    if n == 0 {
        return 0;
    }
    let m = xin_fw_flush();
    if m != n {
        rfxi_fail(19, 0, m, n);
    }
    let j = 0;
    while j < m && j < 256 fuel 256 {
        rfxi_pq[(rfxi_ppos + j) & RFXI_QM] = rfxi_stx[j];
        j = j + 1;
    }
    rfxi_ppos = wadd(rfxi_ppos, m);
    return 0;
}

// T: every transaction of the alphabet arrives at worker 0 (xin_fw_try's
// calls on one request each)
@trusted("test driver: the front worker") fn rfxi_s_tx() -> u64 {
    rfxi_role(XIN_RF, 2);
    let i = 0;
    while i < RFXI_K fuel RFXI_K {
        xin_take_facts();
        if xe_fe_count() >= XFE_B {
            rfxi_s_flush();
            rfxi_role(XIN_RF, 2);
        }
        let k = xe_fe_count();
        let n = rfxi_reqn[i];
        let st = xe_fe_stage(bufaddr(rfxi_req) + i * RFXI_REQ, n, mem_sl(xin_rawm(), XIN_RAWB, k * XIN_RAWS, XIN_RAWS), XIN_RAWS);
        let took = 0;
        if st == XfeStat.Ok {
            let x = xe_fe_rec(k);
            if xe_fe_used() != n || (xr_flags(x) & XR_F_HOT) == 0 {
                xe_fe_drop_last();
            } else {
                rfxi_stx[k] = i;
                took = 1;
                rfxi_nstaged = wadd(rfxi_nstaged, 1);
            }
        }
        if took == 0 {
            rfxi_today(i);
        }
        i = i + 1;
    }
    return 0;
}

// A: admission's pass over worker 0's ring, each verdict against the
// reference at admission's head
@trusted("test driver: admission's process") fn rfxi_s_adm() -> u64 {
    rfxi_role(XIN_RAP, 3);
    xin_ahead();
    let pass = 0;
    while pass < 64 fuel 64 {
        let p0 = rfxi_apos;
        let j = xin_drain1(0);
        if j == 0 {
            break;
        }
        let fb = bufaddr(xin_fb);
        let k = 0;
        let q = 0;
        while q < j && q < 255 fuel 255 {
            let x = xin_ent(p0 + q);
            let i = rfxi_pq[(p0 + q) & RFXI_QM];
            let fl = xr_flags(x);
            let code = (fl >> 8) & 255;
            if (fl & XR_F_ADMIT) != 0 {
                let ref = xe_ld32(fb + 4 * k) & XAD_PMK;
                k = k + 1;
                rfxi_nadm = wadd(rfxi_nadm, 1);
                let ok = 0;
                if xad_hok == 1 {
                    ok = rfxi_ref_admit(i, RFXI_GL, xad_now);
                }
                if ok == 0 {
                    // the reason: not accepted at that head (11), or held already (12)
                    if xad_hok == 1 && rfxi_accept(i, RFXI_CHAIN, RFXI_GL, xad_now) == 1 {
                        rfxi_fail(12, i, 1, rfxi_pool[i]);
                    } else {
                        rfxi_fail(11, i, 1, 0);
                    }
                }
                if rfxi_pool[i] != 1 {
                    rfxi_pool[i] = 1;
                    rfxi_ref[i] = ref;
                }
                if rfxi_canary == 3 && k == 1 {
                    // canary: an admitted ref dropped from the pool
                    xe_adm_drop(ref);
                }
            } else if code == XadRej.Dup {
                rfxi_nchk = wadd(rfxi_nchk, 1);
                if rfxi_pool[i] == 0 {
                    rfxi_fail(15, i, code, 0);
                }
            } else if code == XadRej.Incl {
                rfxi_nchk = wadd(rfxi_nchk, 1);
                if rfxi_seen[i] == 0 || rfxi_seen[i] <= xad_now {
                    rfxi_fail(16, i, code, rfxi_seen[i]);
                }
            } else if code == XadRej.Full {
                rfxi_nchk = wadd(rfxi_nchk, 1);
            } else {
                rfxi_today(i);
            }
            q = q + 1;
        }
        rfxi_apos = wadd(rfxi_apos, j);
        pass = pass + 1;
    }
    return 0;
}

// H: a new head
@trusted("test driver: the head env") fn rfxi_s_head() -> u64 {
    if rfxi_env == 0 {
        return 0;
    }
    rfxi_ts = wadd(rfxi_ts, RFXI_DT);
    rfxi_num = wadd(rfxi_num, 1);
    let e = imp_env_m();
    store64(e + BE_TIMESTAMP, rfxi_ts);
    store64(e + BE_NUMBER, rfxi_num);
    return 0;
}

// N: a block holding every pooled transaction finalized: admission's refs'
// seen values put and freed (xin_fins's put, xe_adm_fin); today's
// path's included as well (the mempool table answers for those)
@trusted("test driver: finalization") fn rfxi_s_fin() -> u64 {
    let rb = bufaddr(rfxi_refs);
    let n = 0;
    let i = 0;
    while i < RFXI_K fuel RFXI_K {
        if rfxi_pool[i] == 1 {
            let x = xe_adm_rec(rfxi_ref[i]);
            xsn_kv_put(XSN_T_SEEN, x + XR_SEEN, load64(x + XR_VB), rfxi_ts);
            xe_st32(mem_sl(rb, 64, 4 * n, 4), rfxi_ref[i]);
            n = n + 1;
        }
        if rfxi_pool[i] != 0 {
            rfxi_seen[i] = rfxi_rvb[i];
            rfxi_pool[i] = 0;
        }
        i = i + 1;
    }
    if n > 0 {
        xe_adm_fin(mem_sl(rb, 64, 0, 4 * n), n);
    }
    return 0;
}

@trusted("test driver") fn rfxi_step(s: u64) -> u64 {
    if rfxi_sn < RFXI_SEQ {
        rfxi_seq[rfxi_sn] = s;
    }
    rfxi_sn = wadd(rfxi_sn, 1);
    rfxi_nstep = wadd(rfxi_nstep, 1);
    if rfxi_canary == 9 {
        // a trace (not a canary): each step's letter before it runs
        put(rfxi_letters[s & 7]);
        flush();
    }
    if s == 0 {
        rfxi_s_env();
    } else if s == 1 {
        rfxi_s_gas();
    } else if s == 2 {
        rfxi_s_leader();
    } else if s == 3 {
        rfxi_s_tx();
    } else if s == 4 {
        rfxi_s_flush();
    } else if s == 5 {
        rfxi_s_adm();
    } else if s == 6 {
        rfxi_s_head();
    } else {
        rfxi_s_fin();
    }
    rfxi_abs_intake();
    return 0;
}

// ---- a fresh state ----------------------------------------------------------------------------

// Back to a node that just started: no head env, no gas table, nothing
// published, the worker with no facts and nothing staged, the ring drained,
// admission with no head and an empty pool, the forward, mempool and seen
// tables without the alphabet's entries.
@trusted("test driver: the engine's state reset between sequences") fn rfxi_reset() -> u64 {
    // what the ring still holds drained (its verdicts checked as a step's),
    // then every pooled ref freed
    if rfxi_apos < rfxi_ppos {
        rfxi_s_adm();
    }
    let rb = bufaddr(rfxi_refs);
    let n = 0;
    let j = 0;
    while j < RFXI_K fuel RFXI_K {
        if rfxi_pool[j] == 1 {
            xe_st32(mem_sl(rb, 64, 4 * n, 4), rfxi_ref[j]);
            n = wadd(n, 1);
        }
        j = wadd(j, 1);
    }
    if n > 0 && n <= 16 {
        xe_adm_fin(mem_sl(rb, 64, 0, 4 * n), n);
    }
    let i = 0;
    while i < RFXI_K fuel RFXI_K {
        xsn_kv_del(XSN_T_MP, bufaddr(rfxi_rhash) + 32 * i);
        xsn_kv_del(XSN_T_SEEN, bufaddr(rfxi_rseen) + 32 * i);
        let kk = load64(bufaddr(rfxi_rrep) + 32 * i) | 1;
        let h = (kk >> 48) & XIN_FWM;
        xin_fwk[h] = 0;
        xin_fwv[h] = 0;
        rfxi_pool[i] = 0;
        rfxi_seen[i] = 0;
        rfxi_mfp[i] = 0;
        rfxi_ref[i] = 0;
        i = i + 1;
    }
    // the node: no env, no gas table
    let e = imp_env_m();
    let b = 0;
    while b < BE_SIZE fuel BE_SIZE {
        store8(e + b, 0);
        b = b + 1;
    }
    i = 0;
    while i < 64 fuel 64 {
        gp_tab[i] = 0;
        i = i + 1;
    }
    gas_ver = 0;
    // the control page's facts and head
    let c = xin_ctlp();
    b = 0;
    while b < 40 fuel 40 {
        store8(c + b, 0);
        b = b + 1;
    }
    b = 0;
    while b < 40 fuel 40 {
        store8(c + XIN_C_HEAD + b, 0);
        b = b + 1;
    }
    xin_lhd = 0;
    // the worker
    xin_cv = 0;
    xe_fe_cfg(0, 0, 0, 0, 0);
    xe_fe_reset();
    // admission's head
    xin_ahd[0] = 0;
    xin_ahd[1] = 0;
    xin_ahd[2] = 0;
    xin_ahd[3] = 0;
    xad_hok = 0;
    xad_now = 0;
    xad_cap = 0;
    xsn_hd = 0;
    rfxi_env = 0;
    rfxi_ts = 0;
    rfxi_num = 0;
    rfxi_sn = 0;
    rfxi_nseq = wadd(rfxi_nseq, 1);
    if xe_adm_pooled() != rfxi_pool0 {
        rfxi_fail(20, 0, xe_adm_pooled(), rfxi_pool0);
    }
    return 0;
}

// ---- setup -----------------------------------------------------------------------------------

// the alphabet signed with valid_before = now + its offset, and its
// reference view (decoded between rs_pool_mark and rs_pool_release)
@trusted("test driver") fn rfxi_alphabet(now: u64) -> u64 {
    if rfxi_apos != rfxi_ppos || xe_fe_count() != 0 {
        rfxi_fail(20, 0, rfxi_ppos - rfxi_apos, 0);
    }
    let i = 0;
    while i < RFXI_K fuel RFXI_K {
        let v = rfxi_tf(i, 2);
        let off = 120;
        if v == 1 {
            off = 250;
        } else if v == 2 {
            off = 350;
        }
        // a new transaction in template i's place: the reference holds
        // nothing of it (the family re-signs only after a finalization)
        if rfxi_pool[i] != 0 || rfxi_mfp[i] != 0 {
            rfxi_fail(20, i, rfxi_pool[i], 0);
        }
        rfxi_seen[i] = 0;
        rfxi_build(i, wadd(now, off));
        rfxi_refview(i);
        i = i + 1;
    }
    return 0;
}

// a balance cell for each sender (admission's process reads the leader's
// caches, xe_seam_node.tl's layout): ample, known from head hd (the
// leader refreshes them at each step, as xin_lfill and xin_lref do from its
// state)
@trusted("test driver: the leader's balance cells") fn rfxi_balances(hd: u64) -> u64 {
    let i = 0;
    while i < RFXI_K fuel RFXI_K {
        if rfxi_rok[i] == 1 {
            let si = xai_insert(bufaddr(rfxi_rsnd) + 32 * i);
            if si < xsn_baln {
                let c = xsn_balc(si);
                let s1 = load64(c);
                store64(c, wadd(s1 | 1, 0));
                store64(c + 8, wadd(hd, 1));
                store64(c + 16, 0);
                store64(c + 24, 0);
                store64(c + 32, 1099511627776);
                store64(c, wadd(s1 | 1, 1));
            } else {
                rfxi_fail(20, i, si, 0);
            }
        }
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: the engine's processes set up as xin_start and xin_achild do, in one process") fn rfxi_setup() -> u64 {
    hash_use_jit();
    tempo_schemas();
    pc_jit_init();
    sk_init();
    rpc_init();
    // the node's import state, as the validator has it before its intake
    // starts (imp_env all zero: no head yet)
    imp_init(imp_sched_builtin(RFXI_CHAIN));   // the devnet's built-in schedule (1337: every fork through T13)
    if xin_init(1) != 1 {
        rfxi_fail(20, 0, 0, 1);
        return 1;
    }
    // front worker 0 (xin_role_f), then admission's process (xin_achild)
    xin_role_f(0);
    xe_adm_open();
    xe_adm_tfix();
    if xe_adm_part(0, xin_alo, 0, XIN_FPA) != 0 || xsn_ap_on() != 0 {
        rfxi_fail(20, 0, 1, 0);
        return 1;
    }
    rfxi_pool0 = xe_adm_pooled();
    // the reference's table
    rfxi_tab_on();
    rfxi_gtx = gp(GP_TX);
    rfxi_gz = gp(GP_TX_DATA_ZERO);
    rfxi_gf = gp(GP_TX_FLOOR_PER_TOKEN);
    rfxi_gcap = gp(GP_TX_GAS_CAP);
    rfxi_tab_off();
    rfxi_alphabet(RFXI_T0);
    rfxi_balances(1);
    return 0;
}

// ---- runs ---------------------------------------------------------------------------------------

// x: every sequence of d steps over E G L T F A H (E and G at most once)
@trusted("test driver") fn rfxi_exhaustive(d: u64) -> u64 {
    let total = 1;
    let k = 0;
    while k < d && k < 16 fuel 16 {
        total = total * 7;
        k = k + 1;
    }
    let s = 0;
    while s < total fuel 40353607 {
        let x = s;
        let ne = 0;
        let ng = 0;
        k = 0;
        while k < d && k < 16 fuel 16 {
            rfxi_dg[k] = x % 7;
            if rfxi_dg[k] == 0 {
                ne = ne + 1;
            }
            if rfxi_dg[k] == 1 {
                ng = ng + 1;
            }
            x = x / 7;
            k = k + 1;
        }
        if ne <= 1 && ng <= 1 {
            rfxi_reset();
            k = 0;
            while k < d && k < 16 fuel 16 {
                rfxi_step(rfxi_dg[d - 1 - k]);
                k = k + 1;
            }
        }
        s = s + 1;
    }
    return 0;
}

// b: E G L, then B blocks of T F A N H L, the alphabet signed again at each
// block's head
@trusted("test driver") fn rfxi_blocks(nb: u64) -> u64 {
    rfxi_reset();
    rfxi_step(0);
    rfxi_step(1);
    rfxi_step(2);
    let b = 0;
    while b < nb fuel 1000000 {
        rfxi_alphabet(rfxi_ts);
        rfxi_step(3);
        rfxi_step(4);
        rfxi_step(5);
        rfxi_step(7);
        rfxi_step(6);
        rfxi_step(2);
        if rfxi_sn > RFXI_SEQ - 8 {
            rfxi_sn = 3;
        }
        b = b + 1;
    }
    return 0;
}

// r: n runs of l random steps from seed s
@trusted("test driver") fn rfxi_random(seed: u64, n: u64, l: u64) -> u64 {
    rfxi_rng = seed;
    let r = 0;
    while r < n fuel 100000000 {
        rfxi_reset();
        let k = 0;
        while k < l && k < RFXI_SEQ fuel RFXI_SEQ {
            rfxi_step(rfxi_rand() % 8);
            k = k + 1;
        }
        r = r + 1;
    }
    return 0;
}

// d: each transaction of the alphabet in hex, its request, its reference view
@trusted("test driver: a dump") fn rfxi_dump() -> u64 {
    let i = 0;
    while i < RFXI_K fuel RFXI_K {
        put_num(i);
        put(' ');
        let rw = bufaddr(rfxi_raw) + i * RFXI_RAW;
        let k = 0;
        while k < rfxi_rawn[i] fuel RFXI_RAW {
            put(rfxi_hexd[load8(rw + k) >> 4]);
            put(rfxi_hexd[load8(rw + k) & 15]);
            k = wadd(k, 1);
        }
        put(' ');
        put_num(rfxi_rt[i]);
        put(' ');
        put_num(codec_err);
        put(' ');
        put_num(rfxi_rkind[i]);
        put(' ');
        put_num(rfxi_rok[i]);
        put(' ');
        put_num(rfxi_rig[i]);
        put(' ');
        put_num(rfxi_rgl[i]);
        put(10);
        i = wadd(i, 1);
    }
    let rq = bufaddr(rfxi_req);
    let k2 = 0;
    while k2 < rfxi_reqn[0] fuel RFXI_REQ {
        put(load8(rq + k2));
        k2 = wadd(k2, 1);
    }
    put(10);
    flush();
    return 0;
}

@trusted("test driver: main") fn main() -> u64 {
    let t0 = rfxi_ms();
    rfxi_mode = rfxi_arg0(1);
    let nargs = 2;
    if rfxi_mode == 'r' {
        nargs = 4;
    }
    let ai = nargs + 1;
    while ai < argc() && ai < 16 fuel 16 {
        let w = rfxi_argv(ai);
        if w == 3 && rfxi_arg[0] == 'c' && rfxi_arg[1] == 'a' && rfxi_arg[2] == 'p' {
            rfxi_cap = 1;
        } else if w == 1 && rfxi_arg[0] == 'c' {
            rfxi_canary = rfxi_num(ai + 1, 0);
            ai = wadd(ai, 1);
        }
        ai = wadd(ai, 1);
    }
    if rfxi_setup() != 0 {
        flush();
        return 1;
    }
    let a = rfxi_num(2, 1);
    if rfxi_mode == 'd' {
        rfxi_dump();
    } else if rfxi_mode == 'x' {
        rfxi_exhaustive(a);
    } else if rfxi_mode == 'b' {
        rfxi_blocks(a);
    } else if rfxi_mode == 'r' {
        rfxi_random(a, rfxi_num(3, 100), rfxi_num(4, 20));
    } else {
        return 2;
    }
    rfxi_reset();
    let ms = wsub(rfxi_ms(), t0);
    if rfxi_bad == 0 {
        rfxi_puts(bufaddr(rfxi_m_ok), 24);
    } else {
        rfxi_puts(bufaddr(rfxi_m_fd), 32);
    }
    put(rfxi_mode);
    put(' ');
    put_num(a);
    rfxi_puts(bufaddr(rfxi_m_s9), 16);
    put_num(rfxi_canary);
    rfxi_puts(bufaddr(rfxi_m_s1), 16);
    put_num(rfxi_nseq - 1);
    rfxi_puts(bufaddr(rfxi_m_s2), 16);
    put_num(rfxi_nstep);
    rfxi_puts(bufaddr(rfxi_m_s3), 16);
    put_num(rfxi_nchk);
    rfxi_puts(bufaddr(rfxi_m_s4), 16);
    put_num(rfxi_nstaged);
    rfxi_puts(bufaddr(rfxi_m_s5), 16);
    put_num(rfxi_nadm);
    rfxi_puts(bufaddr(rfxi_m_s6), 16);
    put_num(rfxi_ntoday);
    rfxi_puts(bufaddr(rfxi_m_s10), 16);
    put_num(rfxi_rig[0]);
    rfxi_puts(bufaddr(rfxi_m_s7), 16);
    put_num(rfxi_bad);
    rfxi_puts(bufaddr(rfxi_m_s8), 16);
    put_num(ms);
    put(10);
    flush();
    if rfxi_bad != 0 {
        return 1;
    }
    return 0;
}
