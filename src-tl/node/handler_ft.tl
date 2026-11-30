// node handler_ft.tl: the transaction handler's fast lanes (docs/ENGINE.md
// section 3 item 4, workstream W5), checked. Each lane does one step of
// node/handler.tl's hd_aa for the shape txgen's tip20 preset sends (a 0x76
// transfer of a TIP-20 token on an expiring nonce, its fee in the
// validator's token) with the same reads, writes, warm marks, gas and logs
// as the generic code it stands in for, but each slot looked up once and
// its key derived directly, not through the generic layers (the gen0
// program's cell reads, the dispatcher, the mapping memo). Globals and
// helpers stay in handler.tl, which is built first.
//
// HD_FT = 0 builds the generic path only: node/sources.sh writes that copy
// of this file when HD_FT=0 is set, which tests/node/ft/run.sh uses to
// check blocks the lanes built against an importer without them.
@deterministic;

const HD_FT = 1;

// 256 bytes of scratch: a mapping preimage (0..64), its digest (64..96), a
// value's 32 bytes (96..128) and two words (128..160, 160..192).
const HD_FT_BYTES = 256;
var hd_ft_b: u64;

@span(return, HD_FT_BYTES) fn hd_ftb() -> u64 {
    if hd_ft_b == 0 {
        hd_ft_b = nd_alloc(HD_FT_BYTES);
    }
    if hd_ft_b == 0 { exit(99); }
    return hd_ft_b;
}

// ---- admission --------------------------------------------------------------
// The shape every lane serves, decided once per transaction, in hd_aa after
// its validity checks (AaChainOk, IntrOk, the signature, nonce key and
// calls) and before the first lane (hd_ftf_resolve), with nothing written
// yet. An FtTx comes only from hd_ft_admit (tl0c/units.tl: 115 elsewhere),
// and hd_ftf_resolve, hd_ftn_mark, hd_ftf_pre, hd_ftt_call and hd_ftf_post
// each take one, passed only under ft != 0 (116), so no lane runs on a
// transaction outside it and none checks these conditions again:
//  - plain block execution: no TL_PAR record (px_rec == 0: px_begin and
//    px_end bracket whole transactions) and no RPC simulation (hd_rpc == 0,
//    set before hd_aa), so the px_* windows are no-ops;
//  - fork T12 or later (so T9 for the fee lane, T11 for the nonce window and
//    the ring's size);
//  - the expiring nonce key (hd_aa's expiring == 1);
//  - no keychain signature and no key authorization: hd_kc_on is then 0
//    for the whole transaction (hd_exec_tx clears it; only the keychain
//    path and a same-transaction key authorization set it);
//  - the payer is the sender (no fee payer);
//  - one call, to a TIP-20 (the 12-byte 0x20c0 prefix, np_is_tip20), with
//    68 bytes of calldata starting with transfer's selector 0xa9059cbb
//    (hd_calls_of's records, written at hd_aa's start and by nothing else
//    the transaction runs).
// Anything else runs the generic path from the start, as before.
sealed FtTx = hd_ft_admit;

// The fast lanes' steps that write the transaction's state run inside hd_aa's
// open journal (node/handler.tl session TxJournal): each takes its TxOpen as
// a ghost parameter (erased).
session TxJournal {
    TxOpen: hd_ftt_call;
    TxOpen: hd_ftf_post;
}

fn hd_ft_admit(sender20: u64, keychain: u64, has_ka: u64, expiring: u64) -> FtTx {
    if HD_FT != 1 || px_rec != 0 || hd_rpc != 0 || tempo_before(Fork.T12) || expiring != 1 || keychain != 0 || has_ka != 0 {
        return 0;
    }
    if hd_ncalls != 1 || hd_cto[0] == 0 || hd_ctol[0] != 20 || hd_clen[0] != 68 || hd_is_tip20(hd_cto_at(0)) == 0 || hd_get32be(hd_cdata_at(0, 4)) != 0xa9059cbb {
        return 0;
    }
    if hd_eq(hd_fpay(), sender20, 20) == 0 {
        return 0;                    // sponsored
    }
    return 1;
}

// ---- the entry cache ------------------------------------------------------
// A state.tl entry's index stays what hd_ent returned until sx_reset ends
// its generation: exec/state.tl's "gen Sx" protects the tables an index is
// found in, and tl0c refuses a write of them outside sx_reset, sx_init,
// sx_slot and sx_slookup (151). Kept indexes skip hd_ent (hd_acct, the key
// word, sx_sfind) and the key's derivation (hd_map) on later transactions:
//  - slots whose key is fixed for the block: the NonceManager's ring
//    pointer (slot 3, hd_ftg_ring) and the fee manager's validator_tokens
//    [coinbase] (hd_ftg_vt) are looked up in the tables by @pure_in(Sx)
//    functions (they read only the tables and constants and write only
//    their scratch: 152, 153), which the compiler memoises per generation,
//    keyed by their chain- and block-stage arguments (@stage, 156);
//  - slots keyed by the token (transaction stage: no memo) are kept in
//    @cache(Sx) globals, which sx_reset empties (an entry kept anywhere
//    else is 155, one read past a call that may reach sx_reset 154):
//    hd_ftc_e, the token's currency (slot 4), paused (12) and policy word
//    (7), the registry's token_transfer_policies[token], the token's
//    balances[fee manager] and the fee manager's collected_fees[coinbase]
//    [token], for the token and coinbase at hd_ftcb() (hd_ftc_tok and
//    hd_ftc_cb check them before each read); hd_fts_e, balances[holder] in
//    a token, so the TIP-20 lane takes the fee lane's balances[payer] entry
//    as its balances[from] when the payer is the sender.
// A kept index is taken with the hooks hd_ent's lookup of an existing entry
// runs (hd_ftg_hit), so only the lookup is skipped. Values are always read
// from the entry.
const HD_FTC_N = 6;
const HD_FTC_CUR = 0;      // the token's currency, slot 4
const HD_FTC_PAUSED = 1;   // the token's paused, slot 12
const HD_FTC_S7 = 2;       // the token's slot 7 (transfer_policy_id)
const HD_FTC_BIND = 3;     // the registry's token_transfer_policies[token]
const HD_FTC_BFM = 4;      // the token's balances[fee manager]
const HD_FTC_COLL = 5;     // the fee manager's collected_fees[coinbase][token]
// A kept slot's index: every caller proves it below HD_FTC_N (tl0c/modes.tl,
// 198), so hd_ftc_e[c] needs no bounds check.
type FtcIx = u64 where self < HD_FTC_N;
@cache(Sx) var hd_ftc_e: [SxEnt; 6];   // entry + 1, 0 none
@cache(Sx) var hd_ftc_tv: u64;   // 1: the token group is for the token at hd_ftcb()
@cache(Sx) var hd_ftc_cv: u64;   // 1: collected_fees is for the coinbase at hd_ftcb() + 32
@cache(Sx) var hd_fts_e: SxEnt;  // balances[holder] in token: entry + 1

// 128 bytes: the token (0..20), the coinbase (32..52), hd_fts's token
// (64..84) and holder (96..116).
const HD_FTC_BYTES = 128;
var hd_ftc_b: u64;

@span(return, HD_FTC_BYTES) fn hd_ftcb() -> u64 {
    if hd_ftc_b == 0 {
        hd_ftc_b = nd_alloc(HD_FTC_BYTES);
    }
    if hd_ftc_b == 0 { exit(99); }
    return hd_ftc_b;
}

fn hd_ftc_drop(c: FtcIx) -> u64 {
    hd_ftc_e[c] = 0;
    return 0;
}

// The token group (and collected_fees) for token tok20.
@span(tok20, 20) fn hd_ftc_tok(tok20: u64) -> u64 {
    let b = hd_ftcb();
    if hd_ftc_tv == 0 || hd_eqs(b, tok20, 20) == 0 {
        hd_ftc_drop(HD_FTC_CUR);
        hd_ftc_drop(HD_FTC_PAUSED);
        hd_ftc_drop(HD_FTC_S7);
        hd_ftc_drop(HD_FTC_BIND);
        hd_ftc_drop(HD_FTC_BFM);
        hd_ftc_drop(HD_FTC_COLL);
        hd_copy(b, tok20, 20);
        hd_ftc_tv = 1;
    }
    return 0;
}

// collected_fees for coinbase cb20.
@span(cb20, 20) fn hd_ftc_cb(cb20: u64) -> u64 {
    let b = hd_ftcb();
    if hd_ftc_cv == 0 || hd_eqs(b + 32, cb20, 20) == 0 {
        hd_ftc_drop(HD_FTC_COLL);
        hd_copy(b + 32, cb20, 20);
        hd_ftc_cv = 1;
    }
    return 0;
}

// What hd_ent's lookup of an existing entry e does besides finding it:
// state.tl's hooks for its account (sx_slot's tp_hit_acct) and for the
// entry (sx_sfind_s's sx_h_hit_slot: a failed soft load retried, px_touch
// under TL_PARX); e. A hook is skipped only where its own first test
// returns at once (exec/tempo.tl tp_hit_acct: tp_apend[i] == 0;
// tp_hit_slot_pre: px_rec != 1 and tp_spend[e] == 0).
fn hd_ftg_hit(e: SxEnt) -> SxEnt {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    let ai = sx_ef(e, 0);
    if ai >= SX_MAXA {
        rt_fatal(95); return 0;
    }
    if tp_apend[ai] != 0 {
        tp_hit_acct(ai);
    }
    if px_rec != 0 || tp_spend[e] != 0 {
        sx_h_hit_slot(e);
    }
    return e;
}

// A kept entry + 1 (0: none): the entry, taken as hd_ent takes it, or
// SX_MAXS: then the caller looks it up.
fn hd_ftg_take(e1: SxEnt) -> SxEnt {
    if e1 == 0 || e1 > SX_MAXS {
        return SX_MAXS;
    }
    return hd_ftg_hit(e1 - 1);
}

// The kept entry of slot c (after the group's check of the key's inputs),
// or SX_MAXS: then the caller looks it up and keeps it (hd_ftc_put).
fn hd_ftc_get(c: FtcIx) -> SxEnt {
    return hd_ftg_take(hd_ftc_e[c]);
}

fn hd_ftc_put(c: FtcIx, e: SxEnt) -> u64 {
    if e < SX_MAXS {
        hd_ftc_e[c] = e + 1;
    }
    return 0;
}

// balances[holder h20] in token tok20, kept by the fee lane: the entry, or
// SX_MAXS.
@span(tok20, 20, h20, 20) fn hd_fts_get(tok20: u64, h20: u64) -> SxEnt {
    let v = hd_fts_e;
    if v == 0 || v > SX_MAXS {
        return SX_MAXS;
    }
    let b = hd_ftcb();
    if hd_eqs(b + 64, tok20, 20) == 0 || hd_eqs(b + 96, h20, 20) == 0 {
        return SX_MAXS;
    }
    return hd_ftg_take(v);
}

@span(tok20, 20, h20, 20) fn hd_fts_put(tok20: u64, h20: u64, e: SxEnt) -> u64 {
    if e >= SX_MAXS {
        return 0;
    }
    let b = hd_ftcb();
    hd_copy(b + 64, tok20, 20);
    hd_copy(b + 96, h20, 20);
    hd_fts_e = e + 1;
    return 0;
}

// ---- generation Sx's lookups: memoised per generation ----------------------
// The address word of the NonceManager (0x4e4f4e4345 00..) and of the fee
// manager (0xfeec 00..): limbs 0..2 (state.tl words, little-endian limbs).
@stage(chain) const HD_FTG_NM1 = 0x4500000000000000;
@stage(chain) const HD_FTG_NM2 = 0x4e4f4e43;
@stage(chain) const HD_FTG_FM2 = 0xfeec0000;

// The entry + 1 of slot (account word aw, key word kw) as state.tl's tables
// hold it now, or 0 when there is none yet: sx_lookup's probe for the
// account and sx_slookup's for the entry, without sx_slookup's create.
@zero_alloc @pure_in(Sx) @span(aw, 32, kw, 32) fn hd_ftg_find(aw: u64, kw: u64) -> SxEnt {
    let ah = sx_ahash_of(aw) & SX_AMASK;
    let ai = SX_MAXA;
    let p = 0;
    while p < 131072 fuel 131072 {
        let h = (ah + p) & SX_AMASK;
        let e = sx_ah(h);
        if e == 0 {
            return 0;
        }
        if e > SX_MAXA {
            return 0;
        }
        if sx_aeq(e - 1, aw) {
            ai = e - 1;
            break;
        }
        p = p + 1;
    }
    if ai >= SX_MAXA {
        return 0;
    }
    let sh = sx_shash_of(ai, kw) & SX_SMASK;
    let q = 0;
    while q < 1048576 fuel 1048576 {
        let h = (sh + q) & SX_SMASK;
        let e = sx_sh(h);
        if e == 0 {
            return 0;
        }
        if e > SX_MAXS {
            return 0;
        }
        let x = e - 1;
        if sx_ef(x, 0) == ai && w_eq(sx_ent(x) + 8, kw) {
            return e;
        }
        q = q + 1;
    }
    return 0;
}

// 160 bytes of scratch for Sx's lookups: a preimage (0..64), its digest
// (64..96), an account word (96..128) and a key word (128..160). Only Sx's
// pure functions name it.
var hd_ftg_s: [u8; 160];

// The NonceManager's expiring_nonce_ring_ptr (slot 3): entry + 1, or 0.
@zero_alloc @pure_in(Sx) fn hd_ftg_ring() -> SxEnt {
    let s = bufaddr(hd_ftg_s);
    store64(s + 96, 0);
    store64(s + 104, HD_FTG_NM1);
    store64(s + 112, HD_FTG_NM2);
    store64(s + 120, 0);
    store64(s + 128, HD_RING_PTR);
    store64(s + 136, 0);
    store64(s + 144, 0);
    store64(s + 152, 0);
    return hd_ftg_find(s + 96, s + 128);
}

// The fee manager's validator_tokens[coinbase] (keccak256(pad32(coinbase) .
// pad32(0)), as hd_map makes it), the coinbase as its address word's limbs
// c0 c1 c2: entry + 1, or 0.
@pure_in(Sx, keccak256) @stage(c0: block, c1: block, c2: block) fn hd_ftg_vt(c0: u64, c1: u64, c2: u64) -> SxEnt {
    let s = bufaddr(hd_ftg_s);
    store64(s, 0);
    store64(s + 8, bswap(c2));
    store64(s + 16, bswap(c1));
    store64(s + 24, bswap(c0));
    store64(s + 32, 0);
    store64(s + 40, 0);
    store64(s + 48, 0);
    store64(s + 56, bswap(HD_FM_VALIDATOR));
    keccak256(s, 64, s + 64);
    store64(s + 96, 0);
    store64(s + 104, 0);
    store64(s + 112, HD_FTG_FM2);
    store64(s + 120, 0);
    store64(s + 128, bswap(load64(s + 88)));
    store64(s + 136, bswap(load64(s + 80)));
    store64(s + 144, bswap(load64(s + 72)));
    store64(s + 152, bswap(load64(s + 64)));
    return hd_ftg_find(s + 96, s + 128);
}

// Limb k (0..2) of the address word of the 20 bytes at a20 (w_from_be's
// 20-byte form): the block's coinbase, read once per transaction.
@zero_alloc @stage(return: block) @span(a20, 20) fn hd_ftg_limb(a20: u64, k: u64) -> u64 {
    if k == 0 {
        return bswap(load64(a20 + 12));
    }
    if k == 1 {
        return bswap(load64(a20 + 4));
    }
    return bswap(load64(a20)) >> 32;
}

// ---- the replay hash, its seen slot and the ring slots, hashed ahead --------
// hd_aa's 0x76 replay hash keccak256(payload || sender) and hd_ftn_mark's
// expiring_nonce_seen slot keccak256(hash || pad32(HD_SEEN)) are functions
// of the transaction's bytes and its sender alone. Once a block's senders
// are recovered (node/import.tl imp_execute1 calls hd_ftk_block where it
// sets hd_hx_t0 and hd_hx_n), hd_ftk_block hashes both for every decoded
// 0x76 transaction whose payload hd_ftp_parse finds in its bytes (the
// payload hd_ftp_sigpay writes and hd_aa hashes; HD_FTDBG checks it against
// tx_sigenc's), HD_FTK_B messages a keccak256_many call (eight at once on
// AVX-512, the same digests as keccak256), into a record per transaction
// that keeps the sender it hashed and the serial of the call that made it.
// hd_aa takes a record's hash (hd_ftk_hh) only within the block it was made
// for (the current serial, and hd_hx_t0 and hd_hx_n as hd_ftk_block set
// them; it runs at every block's start), for the same pool slot (a block's
// slots are not rewritten while it runs; only decoded slots, FieldKind.Tx, are
// hashed, never one dec_txl would still decode) and the same sender bytes;
// hd_ftn_mark takes a seen slot (hd_ftk_seen) only for the same hash.
// Anything else hashes as before. Nothing else changes: the encoder (its
// buffer, which hd_aa reads nothing from after its hash) and sh_chain
// (which tx_sigenc sets before every read) are scratch, and with enc_fault
// set (the canonicality canaries, which count every header the encoder
// writes) nothing is hashed ahead.
// The ring slots keccak256(pad32(ptr) || pad32(HD_RING)) depend on the
// pointer alone: hd_ftk_ring hashes HD_FTK_RN consecutive ones at a time.
const HD_FTK_MAX = 65536;      // IMP_MAX_TX
// A record: the hash (0..32), pad32(HD_SEEN) (32..64: the seen slot's
// preimage is 0..64), the seen slot (64..96), the sender (96..116) and the
// serial that made it (120..128; 0 never).
const HD_FTK_REC = 128;
const HD_FTK_RECB = 8388608;   // HD_FTK_MAX * HD_FTK_REC
const HD_FTK_SB = 2097152;     // HD_FTK_MAX * 32: the senders' block
const HD_FTK_B = 256;          // messages a keccak256_many call
const HD_FTK_PS = 512;         // bytes a message
const HD_FTK_PB = 131072;      // HD_FTK_B * HD_FTK_PS
const HD_FTK_AB = 8192;        // srcs, lens, dsts and records: 4 * HD_FTK_B words
const HD_FTK_RN = 64;          // ring slots hashed at a time
const HD_FTK_QB = 2048;        // HD_FTK_RN * 32
var hd_ftk_r: u64;             // records (mmap'd)
var hd_ftk_p: u64;             // messages
var hd_ftk_a: u64;             // keccak256_many's arrays
var hd_ftk_q: u64;             // ring slots
var hd_ftk_ser: u64;           // hd_ftk_block's calls
var hd_ftk_t0: u64;            // the block's first pool slot
var hd_ftk_n: u64;             // its transactions (0: no records)
var hd_ftk_cur: u64;           // record index + 1 hd_ftk_hh last took
var hd_ftk_rb: u64;            // first ring pointer at hd_ftk_q, + 1 (0: none)
var hd_ftk_hit: u64;           // stats: hashes taken (replay, seen, ring)
var hd_ftk_nmk: u64;           // stats: records made

@span(return, HD_FTK_RECB) fn hd_ftkr() -> u64 {
    if hd_ftk_r == 0 {
        hd_ftk_r = nd_mmap(HD_FTK_RECB);
    }
    if hd_ftk_r == 0 { exit(99); }
    return hd_ftk_r;
}

@span(return, HD_FTK_PB) fn hd_ftkp() -> u64 {
    if hd_ftk_p == 0 {
        hd_ftk_p = nd_mmap(HD_FTK_PB);
    }
    if hd_ftk_p == 0 { exit(99); }
    return hd_ftk_p;
}

@span(return, HD_FTK_AB) fn hd_ftka() -> u64 {
    if hd_ftk_a == 0 {
        hd_ftk_a = nd_alloc(HD_FTK_AB);
    }
    if hd_ftk_a == 0 { exit(99); }
    return hd_ftk_a;
}

@span(return, HD_FTK_QB) fn hd_ftkq() -> u64 {
    if hd_ftk_q == 0 {
        hd_ftk_q = nd_alloc(HD_FTK_QB);
    }
    if hd_ftk_q == 0 { exit(99); }
    return hd_ftk_q;
}

// Record k (k < HD_FTK_MAX).
@span(return, HD_FTK_REC) @pre(k < HD_FTK_MAX) fn hd_ftk_rec(k: u64) -> u64 {
    return mem_sl(hd_ftkr(), HD_FTK_RECB, k * HD_FTK_REC, HD_FTK_REC);
}

// The batch's m messages (each one's replay hash into its record), then
// their records' seen slots (the record's first 64 bytes hashed into it).
@pre(m <= HD_FTK_B) fn hd_ftk_run(m: u64) -> u64 {
    let a = hd_ftka();
    keccak256_many(m, a, a + 8 * HD_FTK_B, a + 16 * HD_FTK_B);
    let i = 0;
    while i < m fuel HD_FTK_B {
        let rec = load64(a + 8 * (3 * HD_FTK_B + i));
        store64(a + 8 * i, rec);
        store64(a + 8 * (HD_FTK_B + i), 64);
        store64(a + 8 * (2 * HD_FTK_B + i), wadd(rec, 64));
        i = i + 1;
    }
    keccak256_many(m, a, a + 8 * HD_FTK_B, a + 16 * HD_FTK_B);
    hd_ftk_nmk = wadd(hd_ftk_nmk, m);
    return 0;
}

// The block's transactions are pool slots t0 .. t0 + n, their senders the
// first 20 of each 32 bytes at snd (import.tl's imp_senders, IMP_MAX_TX * 32
// bytes); px (imp_px_on) nonzero when some are not recovered yet (a TL_PAR
// worker recovers them). Sets hd_hx_t0 and hd_hx_n, then the records.
@span(snd, HD_FTK_SB) fn hd_ftk_block(t0: u64, n: u64, snd: u64, px: u64) -> u64 {
    hd_hx_t0 = t0;
    hd_hx_n = n;
    hd_ftk_n = 0;
    hd_ftk_t0 = t0;
    hd_ftk_cur = 0;
    if HD_FT == 0 || px != 0 || n == 0 || n > HD_FTK_MAX || enc_fault != 0 {
        return 0;
    }
    let ser = wadd(hd_ftk_ser, 1);
    hd_ftk_ser = ser;
    let a = hd_ftka();
    let p = hd_ftkp();
    let m = 0;
    let k = 0;
    while k < n fuel HD_FTK_MAX {
        let tx = wadd(t0, k);
        let ok = 0;
        if tx < POOL {
            if pool_k(tx) == FieldKind.Tx {
                ok = hd_ftp_parse(tx);
            }
        }
        if ok == 1 {
            if m >= HD_FTK_B {
                hd_ftk_run(HD_FTK_B);
                m = 0;
            }
            let r = dec_tx_raw(tx);
            let hb = hd_ftp_hb;
            let pl = hd_ftp_pl;
            if r < POOL && hb < 16 && pl <= HD_FTK_PS - 64 && m < HD_FTK_B {
                let rn = pool_l(r);
                let fits = 0;
                if rn > hb {
                    if pl <= wsub(wsub(rn, 1), hb) {
                        fits = 1;
                    }
                }
                if fits == 1 {
                    // 0x76, the list header (the encoder writes it), the
                    // fields, the sender
                    enc_init();
                    enc_byte(TxType.Tempo);
                    enc_hdr(0xc0, pl);
                    let h = wp;
                    if h <= 16 {
                        let pm = mem_sl(p, HD_FTK_PB, m * HD_FTK_PS, HD_FTK_PS);
                        hd_copy(mem_sl(pm, HD_FTK_PS, 0, h), enc_at(0, h), h);
                        rlp_copy_s(mem_sl(pm, HD_FTK_PS, h, pl), mem_sl(pool_span(r, rn), rn, 1 + hb, pl), pl);
                        let s20 = mem_sl(snd, HD_FTK_SB, k * 32, 20);
                        hd_copy(mem_sl(pm, HD_FTK_PS, h + pl, 20), s20, 20);
                        let rec = hd_ftk_rec(k);
                        hd_copy(mem_sl(rec, HD_FTK_REC, 96, 20), s20, 20);
                        hd_u64_32(mem_sl(rec, HD_FTK_REC, 32, 32), HD_SEEN);
                        store64(rec + 120, ser);
                        store64(a + 8 * m, pm);
                        store64(a + 8 * (HD_FTK_B + m), h + pl + 20);
                        store64(a + 8 * (2 * HD_FTK_B + m), rec);
                        store64(a + 8 * (3 * HD_FTK_B + m), rec);
                        m = m + 1;
                    }
                }
            }
        }
        k = k + 1;
    }
    if m > 0 && m <= HD_FTK_B {
        hd_ftk_run(m);
    }
    hd_ftk_n = n;
    return 0;
}

// hd_aa's replay hash of pool slot tx from sender snd20 into out32 when
// this block's record holds it: 1; else 0, nothing written.
@span(snd20, 20, out32, 32) fn hd_ftk_hh(tx: u64, snd20: u64, out32: u64) -> u64 {
    hd_ftk_cur = 0;
    let n = hd_ftk_n;
    let t0 = hd_ftk_t0;
    if n == 0 || n > HD_FTK_MAX || hd_hx_n != n || hd_hx_t0 != t0 || tx < t0 {
        return 0;
    }
    let k = tx - t0;
    if k >= n {
        return 0;
    }
    let rec = hd_ftk_rec(k);
    if load64(rec + 120) != hd_ftk_ser || hd_eqs(mem_sl(rec, HD_FTK_REC, 96, 20), snd20, 20) == 0 {
        return 0;
    }
    hd_copy(out32, mem_sl(rec, HD_FTK_REC, 0, 32), 32);
    hd_ftk_cur = k + 1;
    hd_ftk_hit = wadd(hd_ftk_hit, 1);
    hd_ftk_pf(k + HD_FTK_PF0, 0);
    hd_ftk_pf(k + HD_FTK_PF1, 1);
    return 1;
}

// The seen slot of record k (a later transaction of this block) prefetched
// in the state's tables ahead of its nonce mark (bk_state_sprefetch: stage
// 0 the index cell, 1 the entry), HD_FTK_PF0 and HD_FTK_PF1 transactions
// ahead: the mark's lookups were DRAM misses.
const HD_FTK_PF0 = 8;
const HD_FTK_PF1 = 4;
fn hd_ftk_pf(k: u64, stage: u64) -> u64 {
    if k >= hd_ftk_n || k >= HD_FTK_MAX || hd_a_nonce == 0 {
        return 0;
    }
    let rec = hd_ftk_rec(k);
    if load64(rec + 120) != hd_ftk_ser {
        return 0;
    }
    return bk_state_sprefetch(mem_sl(hd_a_nonce, 32, 0, 20), mem_sl(rec, HD_FTK_REC, 64, 32), stage);
}

// The seen slot of hash hh into out32 when the record hd_ftk_hh last took
// is hh's: 1; else 0, nothing written.
@span(hh, 32, out32, 32) fn hd_ftk_seen(hh: u64, out32: u64) -> u64 {
    let c = hd_ftk_cur;
    if c == 0 || c > HD_FTK_MAX {
        return 0;
    }
    let rec = hd_ftk_rec(c - 1);
    if load64(rec + 120) != hd_ftk_ser || hd_eqs(mem_sl(rec, HD_FTK_REC, 0, 32), hh, 32) == 0 {
        return 0;
    }
    hd_copy(out32, mem_sl(rec, HD_FTK_REC, 64, 32), 32);
    hd_ftk_hit = wadd(hd_ftk_hit, 1);
    return 1;
}

// The ring slot of pointer ptr (below 2^32: hd_ftn_mark's ring pointer is a
// u32, which it checks before the call) into out32: keccak256(pad32(ptr) ||
// pad32(HD_RING)), hashed HD_FTK_RN at a time.
@span(out32, 32) @pre(ptr < 4294967296) fn hd_ftk_ring(ptr: u64, out32: u64) -> u64 {
    let o = HD_FTK_RN;
    let b = hd_ftk_rb;
    if b != 0 {
        let b0 = b - 1;
        if ptr >= b0 {
            o = ptr - b0;
        }
    }
    if o >= HD_FTK_RN {
        let a = hd_ftka();
        let q = hd_ftkq();
        let p = hd_ftkp();
        let i = 0;
        while i < HD_FTK_RN fuel HD_FTK_RN {
            let pm = mem_sl(p, HD_FTK_PB, i * HD_FTK_PS, 64);
            hd_u64_32(mem_sl(pm, 64, 0, 32), ptr + i);
            hd_u64_32(mem_sl(pm, 64, 32, 32), HD_RING);
            store64(a + 8 * i, pm);
            store64(a + 8 * (HD_FTK_B + i), 64);
            store64(a + 8 * (2 * HD_FTK_B + i), mem_sl(q, HD_FTK_QB, 32 * i, 32));
            i = i + 1;
        }
        keccak256_many_short(HD_FTK_RN, a, a + 8 * HD_FTK_B, a + 16 * HD_FTK_B, 64);
        hd_ftk_rb = ptr + 1;
        o = 0;
    } else {
        hd_ftk_hit = wadd(hd_ftk_hit, 1);
    }
    hd_copy(out32, mem_sl(hd_ftkq(), HD_FTK_QB, 32 * o, 32), 32);
    return 0;
}

// ---- the expiring nonce ---------------------------------------------------

// The NonceManager slot k32's state.tl entry, read as hd_sload reads it
// (looked up, made and loaded when new, then the slot and the account
// warmed): the entry, below SX_MAXS.
@grant(rawstate) @effect(txstate) @span(k32, 32) fn hd_ftn_ent(k32: u64) -> u64 {
    if hd_a_nonce == 0 { exit(99); }   // hd_aa_init allocated it
    let e = hd_ent(hd_a_nonce, k32);
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    hd_warm(hd_a_nonce, e);
    return e;
}

// Entry e takes word w, as hd_sstore writes it (journaled, only when it
// changes the value).
@grant(rawstate) @effect(txstate) fn hd_ftn_set(e: u64, w: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    if w_eq(w, sx_ent(e) + 40) == 0 {
        sx_sto_write(e, w);
    }
    return 0;
}

// The slot of expiring_nonce_seen[k32] (32 bytes) into out32:
// keccak256(k32 || pad32(HD_SEEN)), as hd_map derives it, without its memo
// (a replay hash is new every time), noted (node/handler.tl hd_seen_note).
@span(out32, 32, k32, 32, b, 64) fn hd_ftn_seen_slot(out32: u64, k32: u64, b: u64) -> u64 {
    hd_copy(b, k32, 32);
    hd_u64_32(b + 32, HD_SEEN);
    if hd_ftk_seen(k32, out32) == 0 {
        keccak256(b, 64, out32);
    }
    return hd_seen_note(out32);   // node/handler.tl
}

// check_and_mark_expiring_nonce(hash hh, valid_before vb) at block time
// now, as node/pc_lg_nonce.tl's generated tlg_nonce_do_check_and_mark_
// expiring_nonce runs it unmetered (examples/precompiles/nonce.tl, the
// reference's mod.rs): the same checks, the same slots read and written in
// the same order, each slot looked up once. 0 when marked; otherwise
// nonzero (the window, a replay, a full ring or a stored word that does
// not fit its cell), with nothing written, as the generated op's errors.
// The ring slot hd_ftn_mark is looking up (hd_ringk, keccak256(pad32(ptr)
// || pad32(HD_RING))) and its pointer + 1 (hd_ringh; 0 outside that lookup).
var hd_ringh: u64;
var hd_ringk: [u8; 32];

@grant(rawstate) @effect(txstate) @span(hh, 32) fn hd_ftn_mark(ft: FtTx, hh: u64, vb: u64, now: u64) -> u64 {
    let b = hd_ftb();
    let k = b + 64;
    let w = b + 128;
    // the pointer: expiring_nonce_ring_ptr, slot 3 (a u32 in its word)
    let ep = hd_ftg_take(hd_ftg_ring());
    if ep < SX_MAXS {
        hd_warm(hd_a_nonce, ep);     // hd_ftn_ent's marks
    } else {
        hd_u64_32(k, HD_RING_PTR);
        ep = hd_ftn_ent(k);
    }
    let pw = sx_ent(ep) + 40;
    let ptr = w_low64(pw);
    if w_fits64(pw) == 0 || ptr >= 4294967296 {
        return 7;
    }
    // the window: valid_before in (now, now + MAX_EXPIRY_SECS], 300 s from
    // T11 (an FtTx is T12+)
    if vb <= now || vb - now > 300 {
        return 3;
    }
    // not live: expiring_nonce_seen[hash] <= now (a u64 in its word)
    hd_ftn_seen_slot(k, hh, b);
    let es = hd_ftn_ent(k);
    let sw = sx_ent(es) + 40;
    if w_fits64(sw) == 0 {
        return 7;
    }
    if w_low64(sw) > now {
        return 4;
    }
    // the ring slot at the pointer: expiring_nonce_ring[ptr], its pointer
    // offered to a backend whose miss answer reads the ring
    // (node/state_disk3_hot.tl d3h_ring_at) while it is looked up
    hd_ftk_ring(ptr, k);
    hd_copy(bufaddr(hd_ringk), k, 32);
    hd_ringh = ptr + 1;
    let er = hd_ftn_ent(k);
    hd_ringh = 0;
    let old = b + 96;
    w_to_be(old, 0, sx_ent(er) + 40);
    if hd_iszero(old, 32) == 0 {
        // evict the hash it holds, which must have expired
        hd_ftn_seen_slot(k, old, b);
        let eo = hd_ftn_ent(k);
        let ow = sx_ent(eo) + 40;
        if w_fits64(ow) == 0 {
            return 7;
        }
        if w_low64(ow) > now {
            return 6;
        }
        w_zero(w);
        hd_ftn_set(eo, w);
    }
    w_from_be(w, hh, 0, 32);
    hd_ftn_set(er, w);
    w_set64(w, vb);
    hd_ftn_set(es, w);
    // the ring holds 3,000,000 from T11 (an FtTx is T12+)
    let np = ptr + 1;
    if np >= 3000000 {
        np = 0;
    }
    w_set64(w, np);
    hd_ftn_set(ep, w);
    hd_ft_count(1);
    return 0;
}

// The lanes' counts since the last P line (node/val_glue.tl node_propose's
// ft_aa= ft_n= ft_f= ft_t=; hd_ft_take reads and clears one): 0x76
// transactions hd_aa ran in this process, and of them the ones the
// expiring-nonce mark, the fee lane (hd_ftf_pre collected) and the TIP-20
// transfer lane took.
var hd_ft_c: [u64; 4];

// A lane's counter: 0 the generic path, 1 to 3 the lanes (198 proves it).
type FtLane = u64 where self < 4;

@total fn hd_ft_count(k: FtLane) -> u64 {
    hd_ft_c[k] = wadd(hd_ft_c[k], 1);
    return 0;
}

@total fn hd_ft_take(k: FtLane) -> u64 {
    let v = hd_ft_c[k];
    hd_ft_c[k] = 0;
    return v;
}

// ---- the fee path ----------------------------------------------------------
// resolve_fee_context, collect_fee_pre_tx and collect_fee_post_tx (node/
// handler.tl hd_resolve_token + hd_fee_check, hd_fee_pre, hd_fee_post) for
// the shape where the fee token is the one TIP-20 the transaction's single
// transfer / transferWithMemo call names, the payer is the sender (no
// sponsor, no access key), there is no stored user preference, the token's
// currency is the short form "USD", the validator token is the fee token
// (no AMM route), the token's policy is the builtin ALLOW_ALL with no
// registry binding (T9+), and the run is plain block execution (no
// simulation, no TL_PAR record, so the px_* windows are no-ops). Every slot
// is looked up once and its entry kept for the later steps of the same
// transaction (state.tl entries live until the block ends), the warm marks
// set where the generic code sets them. Each lane checks its preconditions
// reading only what the generic step reads first, in the same order, and
// writes nothing before they all hold: otherwise it answers "not taken" and
// the generic step runs from the start (its reads only re-warm warm slots).
// hd_fr (resolve_fee_context's read log) is left empty: only hd_exec_tx's
// non-0x76 path and simulations replay it, and they resolve generically.
var hd_ftf_on: u64;   // 1: hd_ftf_resolve took this tx; 2: hd_ftf_pre collected its fee
@cache(Sx) var hd_ftf_eb: SxEnt;   // entry: balances[payer] in the fee token
@cache(Sx) var hd_ftf_ec: SxEnt;   // entry: the fee token's currency (slot 4)
@cache(Sx) var hd_ftf_ev: SxEnt;   // entry: the fee manager's validator_tokens[coinbase]
@cache(Sx) var hd_ftf_ef: SxEnt;   // entry: balances[fee manager] in the fee token

// 256 bytes of scratch: the payer's balance slot (0..32), the fee manager's
// (32..64), a key (64..96), a value's 32 bytes (96..128), two words
// (128..160, 160..192) and collected_fees[coinbase] (192..224).
const HD_FTF_BYTES = 256;
var hd_ftf_b: u64;
var hd_ftf_t: u64;       // 32 bytes: the fee token the lane resolves (named or inferred)

@span(return, 32) fn hd_ftc_named() -> u64 {
    if hd_ftf_t == 0 {
        hd_ftf_t = nd_alloc(32);
    }
    if hd_ftf_t == 0 { exit(99); }
    return hd_ftf_t;
}

@span(return, HD_FTF_BYTES) fn hd_ftfb() -> u64 {
    if hd_ftf_b == 0 {
        hd_ftf_b = nd_alloc(HD_FTF_BYTES);
    }
    if hd_ftf_b == 0 { exit(99); }
    return hd_ftf_b;
}

// Slot k32 of a20 as hd_sload reads it (looked up, loaded when new, the
// slot and its account warmed): the entry, below SX_MAXS.
@grant(rawstate) @effect(txstate) @span(a20, 20, k32, 32) fn hd_ftf_ent(a20: u64, k32: u64) -> u64 {
    let e = hd_ent(a20, k32);
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    hd_warm(a20, e);
    return e;
}

// Entry e's value: big-endian into out32 (hd_ftf_be), or as a word into w
// (hd_ftf_word).
@grant(rawstate) @effect(txstate) @span(out32, 32) fn hd_ftf_be(e: u64, out32: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    w_to_be(out32, 0, sx_ent(e) + 40);
    return 0;
}

@grant(rawstate) @effect(txstate) @span(w, 32) fn hd_ftf_word(w: u64, e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    w_copy(w, sx_ent(e) + 40);
    return 0;
}

// hd_resolve_token then hd_fee_check for admitted tx (ft: its payer is the
// sender, its one call a transfer into a TIP-20), max_fee maxw: 0 not taken
// (run both generically); 1 resolved and covered (both IfRes.Ok); 2 the
// payer's balance is below max_fee (hd_fee_check's IfRes.Invalid, hd_fc_last
// 3).
@grant(rawstate) @effect(txstate) fn hd_ftf_resolve(ft: FtTx, tx: u64, maxw: AmountW) -> u64 {
    hd_ftf_on = 0;
    if HD_FCDEBUG != 0 {
        return 0;
    }
    // a fee token the transaction names (txgen's tip20 preset: pathUSD) is
    // the fee token, with no other read (hd_resolve_token's first case);
    // hd_fee_check then reads its currency only when max_fee != 0
    let ftk = fld(pool_v(tx), T_FEE_TOKEN);
    let named = pool_p(ftk) != 0;
    if named && (pool_l(ftk) != 20 || w_is_zero(maxw)) {
        return 0;
    }
    hd_fr_n = 0;
    let b = hd_ftfb();
    let k = b + 64;
    let v = b + 96;
    let to = hd_ftc_named();
    if named {
        hd_copy(to, pool_span(ftk, 20), 20);
        if hd_is_tip20(to) == 0 {
            return 0;                // FeeTokenNotTip20: generically
        }
    } else {
        // the one call's token (a TIP-20, the call a transfer: ft)
        hd_copy(to, hd_cto_at(0), 20);
        // the stored user preference: none
        hd_map(k, hd_fpay(), 20, HD_FM_USER);
        let eu = hd_ftf_ent(hd_afm(), k);
        hd_ftf_be(eu, v);
        if hd_iszero(v, 32) == 0 {
            return 0;
        }
    }
    // the fee token is a USD TIP-20 (hd_usd: the short form, 2 * 3 in its
    // last byte, "USD"); for an inferred token hd_fee_check's second read
    // finds it warm
    hd_ftc_tok(to);
    let ec = hd_ftc_get(HD_FTC_CUR);
    if ec < SX_MAXS {
        hd_warm(to, ec);
    } else {
        hd_zero(k, 32);
        store8(k + 31, HD_T20_CURRENCY);
        ec = hd_ftf_ent(to, k);
        hd_ftc_put(HD_FTC_CUR, ec);
    }
    hd_ftf_be(ec, v);
    if load8(v + 31) != 6 || load8(v) != 0x55 || load8(v + 1) != 0x53 || load8(v + 2) != 0x44 {
        return 0;
    }
    hd_copy(hd_ftok(), to, 20);
    // hd_fee_check: the payer's balance covers max_fee
    hd_fc_last = 0;
    hd_map(b, hd_fpay(), 20, HD_T20_BALANCES);
    let eb = hd_ftf_ent(hd_ftok(), b);
    hd_fts_put(hd_ftok(), hd_fpay(), eb);
    let bw = b + 128;
    hd_ftf_word(bw, eb);
    hd_ftf_eb = eb;
    hd_ftf_ec = ec;
    hd_ftf_on = 1;
    if w_lt(bw, maxw) {
        hd_fc_last = 3;
        return 2;
    }
    return 1;
}

// hd_fee_pre(coll) after hd_ftf_resolve took the tx: 0 collected, 1 the
// transaction is invalid (FeeTokenPaused, or the balance below coll), as
// hd_fee_pre returns; 2 not taken (run hd_fee_pre).
@grant(rawstate) @effect(txstate) fn hd_ftf_pre(ft: FtTx, cok: AaChainOk, coll: AmountW) -> u64 {
    if hd_ftf_on != 1 {
        return 2;
    }
    hd_ftf_on = 0;
    if w_is_zero(coll) || px_fee != 0 {   // hd_kc_on and px_rec are 0 (ft)
        return 2;
    }
    hd_fp_init();
    hd_zero(hd_fhop(), 20);
    np_noncred_clear();
    np_init();
    let env = hd_envp();
    let b = hd_ftfb();
    let k = b + 64;
    let v = b + 96;
    // np_fee_warm: validator_tokens[coinbase], which must name the fee
    // token (zero: pathUSD)
    let cb = env + BE_COINBASE;
    let ev = hd_ftg_take(hd_ftg_vt(hd_ftg_limb(cb, 0), hd_ftg_limb(cb, 1), hd_ftg_limb(cb, 2)));
    if ev < SX_MAXS {
        hd_warm(hd_afm(), ev);
    } else {
        hd_map(k, cb, 20, HD_FM_VALIDATOR);
        ev = hd_ftf_ent(hd_afm(), k);
    }
    hd_ftf_be(ev, v);
    if hd_iszero(v, 32) {
        if hd_eqs(hd_apath(), hd_ftok(), 20) == 0 {
            return 2;
        }
    } else if hd_eqs(v + 12, hd_ftok(), 20) == 0 {
        return 2;
    }
    // transfer_policy_id (T9+): the registry's token_transfer_policies
    // [token] (slot 4) unbound (binding_is_set, byte 23), then the token's
    // own id (slot 7 bytes 4..11) ALLOW_ALL (1), which is_authorized_as
    // answers with no read
    if np_a_403 == 0 { exit(99); }
    let a403 = np_a_403;
    hd_ftc_tok(hd_ftok());
    let eg = hd_ftc_get(HD_FTC_BIND);
    if eg < SX_MAXS {
        hd_warm(a403, eg);
    } else {
        hd_map(k, hd_ftok(), 20, 4);
        eg = hd_ftf_ent(a403, k);
        hd_ftc_put(HD_FTC_BIND, eg);
    }
    hd_ftf_be(eg, v);
    if load8(v + 23) != 0 {
        return 2;
    }
    let e7 = hd_ftc_get(HD_FTC_S7);
    if e7 < SX_MAXS {
        hd_warm(hd_ftok(), e7);
    } else {
        hd_zero(k, 32);
        store8(k + 31, 7);
        e7 = hd_ftf_ent(hd_ftok(), k);
        hd_ftc_put(HD_FTC_S7, e7);
    }
    hd_ftf_be(e7, v);
    if hd_iszero(v + 4, 7) == 0 || load8(v + 11) != 1 {
        return 2;
    }
    tlg_tip403_registry_rd_view_out = 1;
    tlg_tip403_registry_rd_auth_out = 1;
    // np_t20_paused, then validate_fee_token's currency read, then
    // hd_paused_peek
    let ep = hd_ftc_get(HD_FTC_PAUSED);
    if ep < SX_MAXS {
        hd_warm(hd_ftok(), ep);
    } else {
        hd_zero(k, 32);
        store8(k + 31, HD_T20_PAUSED);
        ep = hd_ftf_ent(hd_ftok(), k);
        hd_ftc_put(HD_FTC_PAUSED, ep);
    }
    hd_warm(hd_ftok(), hd_ftf_ec);
    hd_ftf_be(ep, v);
    np_flag = hd_iszero(v, 32) == 0;
    if np_flag {
        return 1;                    // FeeTokenPaused
    }
    // hd_bal_add: the payer less coll, the fee manager plus coll
    let w = b + 128;
    let eb = hd_ftf_eb;
    hd_warm(hd_ftok(), eb);
    hd_ftf_word(w, eb);
    if w_lt(w, coll) {
        return 1;
    }
    w_sub(w, w, coll);
    hd_ftn_set(eb, w);
    let ef = hd_ftc_get(HD_FTC_BFM);
    if ef < SX_MAXS {
        hd_warm(hd_ftok(), ef);
    } else {
        hd_map(b + 32, hd_afm(), 20, HD_T20_BALANCES);
        ef = hd_ftf_ent(hd_ftok(), b + 32);
        hd_ftc_put(HD_FTC_BFM, ef);
    }
    hd_ftf_word(w, ef);
    w_add(w, w, coll);
    hd_ftn_set(ef, w);
    // hd_validator_token, hd_fee_route (the same token: no hop) and
    // hd_fee_reserve (nothing for the same token)
    hd_warm(hd_afm(), ev);
    hd_copy(hd_vtok(), hd_ftok(), 20);
    hd_zero(hd_fhop(), 20);
    // hd_noncred_set (T7+): the payer's balance slot, no access key
    np_noncred_init();
    if np_nc_s1 == 0 || np_nc_s2 == 0 { exit(99); }   // np_noncred_init allocates both
    let s1 = np_nc_s1;
    let s2 = np_nc_s2;
    hd_copy(s1, b, 32);
    np_noncred_set(hd_ftok(), hd_akc(), s1, 0, s2);
    hd_ftf_ef = ef;
    hd_ftf_ev = ev;
    hd_ftf_on = 2;
    hd_ft_count(2);
    return 0;
}

// hd_fee_post(actual, coll, env) after hd_ftf_pre collected coll: 0 done,
// 1 not taken (run hd_fee_post). The batch may have moved either balance;
// each is read again from its entry, and the validator token must still be
// the fee token.
@grant(rawstate) @effect(txstate) @span(env, BE_SIZE) @ghost(j) fn hd_ftf_post(ft: FtTx, actual: AmountW, coll: AmountW, env: u64, j: TxOpen) -> u64 {
    if hd_ftf_on != 2 {
        return 1;
    }
    hd_ftf_on = 0;
    if px_fee != 0 || w_is_zero(coll) {   // hd_kc_on and px_rec are 0 (ft)
        return 1;
    }
    let b = hd_ftfb();
    let k = b + 64;
    let v = b + 96;
    let ev = hd_ftf_ev;
    hd_ftf_be(ev, v);
    if hd_iszero(v, 32) {
        if hd_eqs(hd_apath(), hd_ftok(), 20) == 0 {
            return 1;
        }
    } else if hd_eqs(v + 12, hd_ftok(), 20) == 0 {
        return 1;
    }
    hd_fp_init();
    hd_fee_log = 1;
    w_to_be(hd_fee_amt, 0, actual);
    let w = b + 128;
    let rf = b + 160;
    w_sub(rf, coll, actual);
    if w_is_zero(rf) == 0 {
        // hd_bal_add: the fee manager less the refund (an underflow
        // writes nothing), the payer plus it
        let ef = hd_ftf_ef;
        hd_warm(hd_ftok(), ef);
        hd_ftf_word(w, ef);
        if w_lt(w, rf) == 0 {
            w_sub(w, w, rf);
            hd_ftn_set(ef, w);
        }
        let eb = hd_ftf_eb;
        hd_warm(hd_ftok(), eb);
        hd_ftf_word(w, eb);
        w_add(w, w, rf);
        hd_ftn_set(eb, w);
    }
    if w_is_zero(actual) {
        return 0;
    }
    // hd_validator_token, then collected_fees[coinbase][validator token]
    // += actual (the same token: no swap)
    hd_warm(hd_afm(), ev);
    hd_copy(hd_vtok(), hd_ftok(), 20);
    hd_ftc_tok(hd_vtok());
    hd_ftc_cb(env + BE_COINBASE);
    let ek = hd_ftc_get(HD_FTC_COLL);
    if ek < SX_MAXS {
        hd_warm(hd_afm(), ek);
    } else {
        hd_map(b + 192, env + BE_COINBASE, 20, HD_FM_COLLECTED);
        hd_map2(k, hd_vtok(), 20, b + 192);
        ek = hd_ftf_ent(hd_afm(), k);
        hd_ftc_put(HD_FTC_COLL, ek);
    }
    hd_ftf_word(w, ek);
    w_add(w, w, actual);
    hd_ftn_set(ek, w);
    return 0;
}

// ---- the TIP-20 transfer call ---------------------------------------------
// hd_aa's one call transfer(to, amount) into a TIP-20 token (selector
// 0xa9059cbb, 68 bytes of calldata), as ev_precompile runs it: exec/
// tempo.tl tp_precompile, node/pc.tl tempo_precompile_call and np_dispatch,
// the TIP-20 module (node/pc_lg_tip20_node.tl tlg_tip20_node_abi: the input
// cost, np_t20_pre's is_initialized, np_abi_ok, np_mut, then node/
// pc_tip20.tl np_t20_transfer: np_t20_validate_k, np_t20_move, the Transfer
// event) and the TIP-403 registry's token_policy_id, is_authorized_as and
// check_receive_policy (node/pc_lg_tip403_registry.tl). The same slots read
// in the same order with the same gas (np_sload: warm 100, cold 2000 more;
// np_sstore: its cost and refund; np_tload 100; LOG 375 per topic and 8 a
// data byte), the same warm marks, writes and log, and the same globals the
// generic call leaves; each slot is looked up once.
//
// The lane runs only where it is that path's plain case, decided before
// anything changes: from T12 (no fork gate of the path past it), no tracer,
// TL_PAR recorder, RPC simulation or access key; an initialized token; a
// clean recipient word that is nonzero, no TIP-20, not virtual, not the
// receive-policy guard and not the sender; not paused; the token unbound in
// the registry with legacy policy 1 (allow all: is_authorized_as reads
// nothing); no transaction key in the keychain's transient slot; no receive
// policy at the recipient; a balance that covers the amount, both balances
// nonzero before and after (no TIP-1060 credit: tp_sstore_credits returns
// at once) and no overflow; no failed soft load (tp_apend, tp_spend) that
// the generic path's second lookup of a written slot would retry; enough gas that no step can run out (no cold
// load skipped, no SSTORE stipend failure). Each slot is loaded (hd_ent)
// only where the generic call loads it too: before each load the gas spent
// so far leaves the cold surcharge and the stipend, and a check that fails
// after a load is one the generic call makes after the same loads.
// Otherwise HD_FTT_NO, with nothing done, and ev_precompile runs the call.
const HD_FTT_NO = 99;

// 512 bytes of scratch: the slot key (0..32), the registry's address
// (32..52), the recipient as 32 big-endian bytes (64..96, its address at
// 76), the amount (96..128), the two new balances (128..160, 160..192), the
// keychain's account and slot words (192..224, 224..256), the Transfer
// event's topics (256..352) and data (352..384), the recipient word
// (384..416) and a slot word's copy (416..448).
const HD_FTT_BYTES = 512;
var hd_ftt_b: u64;
var hd_ftt_k: u64;       // 1: the constants are written
var hd_ftt_rf: u64;      // hd_ftt_sg's refund
var hd_ftt_n: u64;       // calls the lane ran (stats)

@span(return, HD_FTT_BYTES) fn hd_fttb() -> u64 {
    if hd_ftt_b == 0 {
        hd_ftt_b = nd_alloc(HD_FTT_BYTES);
    }
    if hd_ftt_b == 0 { exit(99); }
    return hd_ftt_b;
}

// The constants: TIP403Registry 0x403c00.. and the Transfer topic.
@span(b, HD_FTT_BYTES) fn hd_ftt_init(b: u64) -> u64 {
    hd_zero(b, HD_FTT_BYTES);
    hd_put64be(b + 32, 0x403c000000000000);
    hd_put64be(b + 256, 0xddf252ad1be2c89b);
    hd_put64be(b + 264, 0x69c2b068fc378daa);
    hd_put64be(b + 272, 0x952ba7f163c4a116);
    hd_put64be(b + 280, 0x28f55a4df523b3ef);
    hd_ftt_k = 1;
    return 0;
}

// The entry of slot k32 of a20 as np_sload's hd_ent finds it (made and
// loaded when new to the block), not warmed: below SX_MAXS.
@grant(rawstate) @effect(txstate) @span(a20, 20, k32, 32) fn hd_ftt_ent(a20: u64, k32: u64) -> u64 {
    let e = hd_ent(a20, k32);
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    return e;
}

// np_sload's gas for entry e as it stands: warm, and the cold surcharge.
fn hd_ftt_slc(e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    if sx_ef(e, 13) == 1 {
        return gp(GP_WARM);
    }
    return gp(GP_COLD_SLOAD);
}

// The gas np_sstore charges to write word val to entry e right after its
// SLOAD warmed it (the static part with the dynamic one), its refund into
// hd_ftt_rf: the same table.
fn hd_ftt_sg(e: u64, val: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    let ea = sx_ent(e);
    let cur = ea + 40;
    let orig = ea + 72;
    let warm = gp(GP_WARM);
    let g = 0;
    let rf = 0;
    if w_eq(cur, val) {
        g = warm;
    } else if w_eq(orig, cur) {
        if w_is_zero(orig) {
            g = gp(GP_SSTORE_SET);
        } else {
            g = gp(GP_SSTORE_RESET);
            if w_is_zero(val) {
                rf = gp(GP_SSTORE_CLEAR_REFUND);
            }
        }
    } else {
        g = warm;
        if w_is_zero(orig) == 0 {
            if w_is_zero(cur) {
                rf = wsub(0, gp(GP_SSTORE_CLEAR_REFUND));
            } else if w_is_zero(val) {
                rf = gp(GP_SSTORE_CLEAR_REFUND);
            }
        }
        if w_eq(orig, val) {
            if w_is_zero(orig) {
                rf = wadd(rf, gp(GP_SSTORE_SET_REFUND));
            } else {
                rf = wadd(rf, wsub(gp(GP_SSTORE_RESET), warm));
            }
        }
    }
    hd_ftt_rf = rf;
    return g;
}

// ev_use of gas the lane already counted: it cannot run out.
fn hd_ftt_use(g: u64) -> u64 {
    if ev_use(g) == 0 {
        rt_fatal(97); return 0;
    }
    return 0;
}

// np_sload's charge and warm marks for entry e (np_warm: its account, then
// the slot).
fn hd_ftt_sld(e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    hd_ftt_use(gp(GP_WARM));
    let ai = sx_ef(e, 0);
    if ai >= SX_MAXA {
        rt_fatal(96); return 0;
    }
    sx_warm_acct(ai);
    if sx_warm_slot(e) == 1 {
        hd_ftt_use(wsub(gp(GP_COLD_SLOAD), gp(GP_WARM)));
    }
    return 0;
}

// np_sstore of word val to entry e (warm, nonzero to nonzero or zero to
// zero: no TIP-1060 credit): its gas, refund and journaled write.
@grant(rawstate) @effect(txstate) fn hd_ftt_sst(e: u64, val: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    let g = hd_ftt_sg(e, val);
    hd_ftt_use(g);
    if hd_ftt_rf != 0 {
        sx_refund_add(hd_ftt_rf);
    }
    if w_eq(sx_ent(e) + 40, val) == 0 {
        sx_sto_write(e, val);
    }
    return 0;
}

// The admitted transaction's one call (ft: transfer's selector, 68 bytes of
// calldata d, into a TIP-20, T12+, no TL_PAR record, RPC simulation or
// access key) of sender si into account t (hd_acct of the call's address)
// with gas (env and now: hd_aa's block env and timestamp): the frame status
// with ev_r_* set as ev_precompile leaves them, or HD_FTT_NO with nothing
// done.
@grant(rawstate) @effect(txstate) @span(d, 68) @pre(t < SX_MAXA && si < SX_MAXA) @ghost(j) fn hd_ftt_call(ft: FtTx, t: u64, si: u64, d: u64, gas: Gas, env: u64, now: u64, j: TxOpen) -> u64 {
    // ---- the context, from what is at hand
    if tr_on != 0 || ev_pc_static != 0 || ev_pc_delegate != 0 || np_inited != 1 {
        return HD_FTT_NO;
    }
    let tw = acct_addr(t);
    if acct_code_len(t) == 0 && tp_cmiss[t] != 1 {
        return HD_FTT_NO;                    // uninitialized: reverts
    }
    if tp_apend[t] != 0 {
        return HD_FTT_NO;                    // a failed soft load the generic lookups retry
    }
    let b = hd_fttb();
    if hd_ftt_k == 0 {
        hd_ftt_init(b);
    }
    let rw = b + 384;
    w_from_be_s(rw, d + 4, 32);
    let r2 = w_ld(rw, 2);
    let r1 = w_ld(rw, 1);
    let r0 = w_ld(rw, 0);
    if w_ld(rw, 3) != 0 || (r2 >> 32) != 0 {
        return HD_FTT_NO;                    // a dirty address word: np_abi_ok refuses it
    }
    if r2 == 0 && r1 == 0 && r0 == 0 {
        return HD_FTT_NO;                    // InvalidRecipient
    }
    if r2 == 0x20c00000 && r1 == 0 {
        return HD_FTT_NO;                    // a TIP-20: InvalidRecipient
    }
    if r1 == 0xfdfdfdfdfdfdfdfd && (r0 >> 48) == 0xfdfd {
        return HD_FTT_NO;                    // virtual (TIP-1022): resolves through the address registry
    }
    if r2 == 0xb10c0000 && r1 == 0 && r0 == 0 {
        return HD_FTT_NO;                    // the receive-policy guard: AddressReserved
    }
    if w_eq(rw, acct_addr(si)) {
        return HD_FTT_NO;                    // to itself
    }
    let pe = tp_env_rec();
    let pnow = now;
    if tp_env_ext == 0 {
        pnow = span_ld64(tp_envg(), TPE_WORDS, TPE_TIMESTAMP / 8);
    } else if pe != env {
        return HD_FTT_NO;
    }
    let aw = b + 64;
    w_to_be(aw, 0, rw);
    let to20 = b + 76;
    let amt = b + 96;
    w_from_be_s(amt, d + 36, 32);
    let a20 = tp_addr20(tw, 0);
    let c20 = tp_addr20(acct_addr(si), 1);
    let r403 = b + 32;
    let k = b;
    let sw = b + 416;
    let g0: u64 = gas;
    let warm = gp(GP_WARM);
    let marg = wadd(gp(GP_COLD_SLOAD), wadd(gp(GP_SSTORE_STIPEND), 1));
    // ---- the slots, loaded in the generic order, the gas counted as it goes
    // the input (T11+: 30 a word, 3 words) and is_initialized's account read
    let u = wadd(90, warm);
    if sx_warm[t] == 0 {
        u = wadd(u, wsub(gp(GP_COLD_ACCOUNT), warm));
    }
    // paused (slot 12)
    if g0 < wadd(u, marg) {
        return HD_FTT_NO;
    }
    hd_ftc_tok(a20);
    let ep = hd_ftc_get(HD_FTC_PAUSED);
    if ep >= SX_MAXS {
        hd_u64_32(k, 12);
        ep = hd_ftt_ent(a20, k);
        hd_ftc_put(HD_FTC_PAUSED, ep);
    }
    u = wadd(u, hd_ftt_slc(ep));
    if w_is_zero(sx_ent(ep) + 40) == 0 {
        return HD_FTT_NO;                    // Paused
    }
    // token_policy_id: the registry's binding token_transfer_policies[token]
    // (slot 4: policy_id u64 at bytes 24..32, is_set at byte 23)
    if g0 < wadd(u, marg) {
        return HD_FTT_NO;
    }
    let eb = hd_ftc_get(HD_FTC_BIND);
    if eb >= SX_MAXS {
        hd_map(k, a20, 20, 4);
        eb = hd_ftt_ent(r403, k);
        hd_ftc_put(HD_FTC_BIND, eb);
    }
    u = wadd(u, hd_ftt_slc(eb));
    w_copy(sw, sx_ent(eb) + 40);
    if (w_ld(sw, 1) & 255) != 0 {
        return HD_FTT_NO;                    // bound
    }
    // then the token's legacy transfer_policy_id (slot 7, bytes 4..12)
    if g0 < wadd(u, marg) {
        return HD_FTT_NO;
    }
    let el = hd_ftc_get(HD_FTC_S7);
    if el >= SX_MAXS {
        hd_u64_32(k, 7);
        el = hd_ftt_ent(a20, k);
        hd_ftc_put(HD_FTC_S7, el);
    }
    u = wadd(u, hd_ftt_slc(el));
    w_copy(sw, sx_ent(el) + 40);
    if (w_ld(sw, 3) & 0xffffffff) != 0 || (w_ld(sw, 2) >> 32) != 1 {
        return HD_FTT_NO;                    // not policy 1 (allow all)
    }
    // authorize_transfer: TLOAD of the keychain's transaction key (slot 4)
    u = wadd(u, warm);
    let kaw = b + 192;
    let kkw = b + 224;
    w_from_be(kaw, hd_akc(), 0, 20);
    w_set64(kkw, 4);
    let ka = sx_lookup(kaw);
    if ka != 0 {
        if ka > SX_MAXA {
            rt_fatal(96); return HD_FTT_NO;
        }
        let te = sx_tfind(ka - 1, kkw, 0);
        if te != 0 {
            if te > SX_MAXT {
                rt_fatal(95); return HD_FTT_NO;
            }
            if w_is_zero(sx_tent(te - 1) + 40) == 0 {
                return HD_FTT_NO;            // an access key spends from its limit
            }
        }
    }
    // check_receive_policy: receive_policies[to] (slot 3, has at byte 31)
    if g0 < wadd(u, marg) {
        return HD_FTT_NO;
    }
    hd_map(k, to20, 20, 3);
    let er = hd_ftt_ent(r403, k);
    u = wadd(u, hd_ftt_slc(er));
    w_copy(sw, sx_ent(er) + 40);
    if (w_ld(sw, 0) & 255) != 0 {
        return HD_FTT_NO;                    // a receive policy
    }
    // _transfer: balances[from] (slot 9), checked and written
    if g0 < wadd(u, marg) {
        return HD_FTT_NO;
    }
    let ef = hd_fts_get(a20, c20);   // the fee lane's balances[payer]
    if ef >= SX_MAXS {
        hd_map(k, c20, 20, 9);
        ef = hd_ftt_ent(a20, k);
    }
    u = wadd(u, hd_ftt_slc(ef));
    if tp_spend[ef] != 0 {
        return HD_FTT_NO;                    // a failed soft load np_sstore's lookup retries
    }
    let fb = sx_ent(ef) + 40;
    if w_lt(fb, amt) {
        return HD_FTT_NO;                    // InsufficientBalance
    }
    let nf = b + 128;
    w_sub(nf, fb, amt);
    if w_is_zero(fb) != w_is_zero(nf) {
        return HD_FTT_NO;                    // x -> 0: a TIP-1060 credit
    }
    u = wadd(u, hd_ftt_sg(ef, nf));
    // then balances[to]
    if g0 < wadd(u, marg) {
        return HD_FTT_NO;
    }
    hd_map(k, to20, 20, 9);
    let et = hd_ftt_ent(a20, k);
    u = wadd(u, hd_ftt_slc(et));
    if tp_spend[et] != 0 {
        return HD_FTT_NO;
    }
    let tb = sx_ent(et) + 40;
    let nt = b + 160;
    if w_add_c(nt, tb, amt) != 0 {
        return HD_FTT_NO;                    // Panic(0x11)
    }
    if w_is_zero(tb) != w_is_zero(nt) {
        return HD_FTT_NO;                    // 0 -> x: a TIP-1060 credit
    }
    u = wadd(u, hd_ftt_sg(et, nt));
    // Transfer(from, to, amount): 3 topics, 32 data bytes
    u = wadd(u, 1756);
    if g0 < wadd(u, wadd(gp(GP_SSTORE_STIPEND), 1)) {
        return HD_FTT_NO;
    }
    // ---- the call: tempo_precompile_call's globals, then each step
    np_env = pe;
    np_now = pnow;
    np_ncalls = wadd(np_ncalls, 1);
    np_nomint = 0;
    np_abi_bad = 0;
    np_t20_a = np_t20_acct(a20);
    np_t20_c = np_t20_acct(c20);
    np_t20_ops[0] = wadd(np_t20_ops[0], 1);
    let saved = cf_gas;
    cf_gas = g0;
    hd_ftt_use(90);
    hd_ftt_use(warm);
    if sx_warm_acct(t) == 1 {
        hd_ftt_use(wsub(gp(GP_COLD_ACCOUNT), warm));
    }
    hd_ftt_sld(ep);
    hd_ftt_sld(eb);
    hd_ftt_sld(el);
    hd_ftt_use(warm);
    let kt = sx_tfind(sx_slot(kaw), kkw, 1);
    if kt == 0 || kt > SX_MAXT {
        rt_fatal(95); return HD_FTT_NO;
    }
    hd_ftt_sld(er);
    hd_ftt_sld(ef);
    hd_ftt_sst(ef, nf);
    hd_ftt_sld(et);
    hd_ftt_sst(et, nt);
    hd_ftt_use(1756);
    let tp = b + 256;
    hd_zero(tp + 32, 64);
    hd_copy(tp + 44, c20, 20);
    hd_copy(tp + 76, to20, 20);
    w_to_be(b + 352, 0, amt);
    hd_lg_add(a20, 3, tp, b + 352, 32);
    np_flag = 0;
    np_rv = 0;
    gd_pend = 0;
    let o = np_o();
    hd_u64_32(o, 1);
    np_out_len = 32;
    let left = cf_gas;
    cf_gas = saved;
    ev_r_gas = left;
    ev_r_len = 32;
    let ro = ev_alloc_nz(32);
    hd_u64_32(ro, 1);
    ev_r_out = ro;
    hd_ftt_n = wadd(hd_ftt_n, 1);
    hd_ft_count(3);
    return EvStatus.Ok;
}

// ---- the replay hash's signing payload ------------------------------------
// tx_sigenc's payload for a 0x76 tx with no fee payer signature, taken from
// the bytes it came as (tempo.tl dec_tx_raw): 0x76 || rlp([fields 0..13,
// signature]), canonical (dec_field takes canonical RLP only, so they are
// what enc_tx_2718 writes), whose fields 0..13 are what tx_sigenc encodes
// with no fee payer (fee_token as encoded, 0x80 in the absent fee payer
// slot, the authorization list and key authorization), the signature (the
// schema's last field, S_TEMPO) the item after them. So the payload is
// 0x76, a list header for the raw list's payload less the signature item,
// and those bytes. 1 when written (wb, wp bytes, as tx_sigenc leaves it);
// 0 when the tx has a fee payer, no kept bytes or bytes that do not end
// with its signature: tx_sigenc then encodes it.
const HD_FTDBG = 0;   // 1: check each payload against tx_sigenc's (halts 98 on a difference)
var hd_ftp_n: u64;    // payloads compared (HD_FTDBG)

var hd_ftp_hb: u64;   // hd_ftp_parse: the list header's bytes after the type byte
var hd_ftp_pl: u64;   // and the payload's field bytes (the list's less the signature item)

// hd_ftp_sigpay's checks of tx's kept bytes: 1 when they hold its payload
// (hd_ftp_hb, hd_ftp_pl set), else 0.
@zero_alloc fn hd_ftp_parse(tx: u64) -> u64 {
    if enc_fault != 0 || TxType(pool_o(tx)) != TxType.Tempo {
        return 0;
    }
    let s = pool_v(tx);
    if pool_p(fld(s, T_FEE_PAYER)) != 0 {
        return 0;
    }
    let r = dec_tx_raw(tx);
    if r >= POOL {
        return 0;
    }
    let n = pool_l(r);
    if n < 3 || n > ENC_CAP - 16 {
        return 0;
    }
    let raw = pool_span(r, n);
    if load8(raw) != TxType.Tempo {
        return 0;
    }
    // the list header after the type byte: hb bytes, its payload the rest
    let h = load8(raw + 1);
    if h < 0xc0 {
        return 0;
    }
    let hb = 1;
    if h > 0xf7 {
        hb = wadd(1, wsub(h, 0xf7));
    }
    if n < wadd(1, hb) {
        return 0;
    }
    let lp = wsub(wsub(n, 1), hb);
    if hdr_size(lp) != hb {
        return 0;
    }
    // the signature item ends the list
    let sf = fld(s, T_SIG);
    let sl = pool_l(sf);
    if sl == 0 || sl > lp {
        return 0;
    }
    let sp = pool_span(sf, sl);
    if wadd(pool_o(sf), sl) != wadd(pool_o(r), n) {
        return 0;
    }
    let sh = hdr_size(sl);
    if sl == 1 && load8(sp) < 0x80 {
        sh = 0;
    }
    let si = wadd(sh, sl);
    if si > lp {
        return 0;
    }
    hd_ftp_hb = hb;
    hd_ftp_pl = wsub(lp, si);
    return 1;
}

fn hd_ftp_sigpay(tx: u64) -> u64 {
    if hd_ftp_parse(tx) == 0 {
        return 0;
    }
    let r = dec_tx_raw(tx);
    if r >= POOL {
        return 0;
    }
    let n = pool_l(r);
    let hb = hd_ftp_hb;
    let pl_ = hd_ftp_pl;
    if n <= hb {
        return 0;
    }
    if pl_ > wsub(wsub(n, 1), hb) {
        return 0;
    }
    let raw = pool_span(r, n);
    sh_init();
    sh_chain = 0;
    enc_init();
    enc_byte(TxType.Tempo);
    enc_hdr(0xc0, pl_);
    enc_copy(mem_sl(raw, n, wadd(1, hb), pl_), pl_);
    if HD_FTDBG == 1 {
        hd_ftp_check(tx);
    }
    return 1;
}

// HD_FTDBG: the payload hd_ftp_sigpay wrote against tx_sigenc's.
@grant(decode) fn hd_ftp_check(tx: u64) -> u64 {
    let a = wp;
    if a > 16777216 { exit(99); }
    hd_copy(hd_bufp(), enc_at(0, a), a);
    tx_sigenc(tx);
    let b = wp;
    if b != a || hd_eqs(enc_at(0, a), mem_sl(hd_bufp(), HD_BUFN, 0, a), a) == 0 {
        put(70); put(84); put(80); put(32); put_num(a); put(32); put_num(b); put(10);
        exit(98);
    }
    hd_ftp_n = wadd(hd_ftp_n, 1);
    return 0;
}

// ---- the calldata token count ---------------------------------------------
// The tokens of the n bytes at a (a zero byte counts 1, any other 4), as
// hd_aa's and tp_aa_intrinsic's byte loops count them: eight bytes a load,
// a byte zero exactly when bit 7 of its byte stays clear in
// ((x & 0x7f..7f) + 0x7f..7f) | x (each byte's sum is at most 0xfe, so no
// byte carries into the next), the zero bytes' marks summed by the
// multiply (at most 8, in the top byte).
@halts("unreviewed") @span(a, n) @pre(n <= 16777216) fn hd_ft_tokens(a: u64, n: u64) -> u64 {
    let z = 0;
    let i = 0;
    while i < n && n - i >= 8 fuel 2097152 {
        let x = load64(a + i);
        let y = wadd(x & 0x7f7f7f7f7f7f7f7f, 0x7f7f7f7f7f7f7f7f) | x;
        let m = ((y ^ 0xffffffffffffffff) & 0x8080808080808080) >> 7;
        z = wadd(z, wmul(m, 0x0101010101010101) >> 56);
        i = i + 8;
    }
    while i < n fuel 16777216 {
        if load8(a + i) == 0 {
            z = wadd(z, 1);
        }
        i = i + 1;
    }
    // z <= n <= 2^24: 4n - 3z is the count and does not wrap
    let t = wsub(wmul(4, n), wmul(3, z));
    if HD_FTDBG == 1 {
        let u = 0;
        let j = 0;
        while j < n fuel 16777216 {
            if load8(a + j) == 0 {
                u = wadd(u, 1);
            } else {
                u = wadd(u, 4);
            }
            j = j + 1;
        }
        if u != t {
            put(70); put(84); put(84); put(32); put_num(t); put(32); put_num(u); put(10);
            exit(98);
        }
    }
    return t;
}

// ---- the base precompiles' warm marks --------------------------------------
// tp_warm_precompiles(FORK_OSAKA) for hd_aa once its slot cache (tp_pwc)
// holds the set for this cache generation: each slot as its fast path
// visits it (tp_hit_acct), marked warm without a journal entry, so the
// ~18 precompiles no longer join the dirty lists every tx (state.tl
// jr_push), which sx_tx_begin, sx_tx_end and the write-back each walk.
// The marks it set are cleared when the tx's journal ends (hd_tx_close,
// hd_tx_drop): a warm the tx began with is never undone inside it (it lies
// below every snapshot), and a precompile the tx otherwise touches is
// journaled and listed as before. What differs from the generic path: an
// untouched live precompile account is not written back unchanged.
// Recording, parallel, traced, RPC and list-less runs take the generic one.
var hd_ftw_l: [u64; 65];
@range(65) var hd_ftw_n: u64;

fn hd_ftw_warm() -> u64 {
    hd_ftw_n = 0;
    let f = tp_pc_fork(FORK_OSAKA);
    if px_rec != 0 || px_div != 0 || tr_on != 0 || hd_rpc != 0 || sx_lists != 1 || sx_dfull != 0 || tp_pwc_gen != sx_gen || tp_pwc_f != wadd(f, 1) {
        return tp_warm_precompiles(FORK_OSAKA);
    }
    let n = tp_pwc_n;
    let q = 0;
    while q < n && q < 65 fuel 65 {
        let i = tp_pwc[q];
        if i >= SX_MAXA {
            rt_fatal(96); return 0;
        }
        tp_hit_acct(i);
        if sx_warm[i] == 0 && hd_ftw_n < 65 {
            sx_warm[i] = 1;
            hd_ftw_l[hd_ftw_n] = i;
            hd_ftw_n = hd_ftw_n + 1;
        }
        q = q + 1;
    }
    pc_count(f);                     // as tp_warm_precompiles leaves pc_fork
    return 0;
}

fn hd_ftw_clear() -> u64 {
    let n = hd_ftw_n;
    let q = 0;
    while q < n && q < 65 fuel 65 {
        let i = hd_ftw_l[q];
        if i < SX_MAXA {
            sx_warm[i] = 0;
        }
        q = q + 1;
    }
    hd_ftw_n = 0;
    return 0;
}

// ---- the receipt's bloom ---------------------------------------------------
// hd_logs_build ORs each log's address and topics into the receipt's bloom
// as it writes the list (import.tl imp_logs_bloom's bits for the same
// items: keccak256 of the item's 20 or 32 bytes, three 11-bit indices from
// its first six bytes). An item's three indices are kept in hd_bl, a
// direct-mapped table of HD_BL_N entries (its 4 words of bytes and the
// packed indices with its length, nonzero once filled): a hit compares the
// whole item and its length, so the bits are always its hash's.
const HD_BL_N = 65536;
const HD_BL_B = 2621440;     // HD_BL_N * 40
var hd_bl_c: u64;
var hd_bl_h: [u8; 32];

@span(return, HD_BL_B) fn hd_blc() -> u64 {
    if hd_bl_c == 0 {
        hd_bl_c = nd_mmap(HD_BL_B);
    }
    if hd_bl_c == 0 { exit(99); }
    return hd_bl_c;
}

@span(bl, 256) fn hd_bl_zero(bl: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store64(bl + 32 * i, 0);
        store64(bl + 32 * i + 8, 0);
        store64(bl + 32 * i + 16, 0);
        store64(bl + 32 * i + 24, 0);
        i = i + 1;
    }
    return 0;
}

// The Transfer(address,address,uint256) topic (handler.tl hd_topic) as
// load64 reads its words, and its packed indices once hd_bl_w32 found
// them (0 before): most logs here are transfers, so its lookup is a compare.
const HD_TT0 = 0x9bc8e21bad52f2dd;
const HD_TT1 = 0xaa8d37fc68b0c269;
const HD_TT2 = 0x16a1c463f1a72b95;
const HD_TT3 = 0xefb323f54d5af528;
var hd_bl_mt: u64;

// Sets the three bloom bits packed in m (11 bits each) in bl.
@span(bl, 256) fn hd_bl_bits(bl: u64, m: u64) -> u64 {
    let b0 = m & 2047;
    let b1 = (m >> 11) & 2047;
    let b2 = (m >> 22) & 2047;
    let o0 = 255 - b0 / 8;
    let o1 = 255 - b1 / 8;
    let o2 = 255 - b2 / 8;
    store8(bl + o0, load8(bl + o0) | (1 << (b0 % 8)));
    store8(bl + o1, load8(bl + o1) | (1 << (b1 % 8)));
    store8(bl + o2, load8(bl + o2) | (1 << (b2 % 8)));
    return 0;
}

// hd_bl's entry for the item k0..k3 (its offset): kept or not.
fn hd_bl_at(k0: u64, k1: u64, k2: u64, k3: u64) -> u64 {
    let h = wmul(k0 ^ wmul(k1, 0x9E3779B97F4A7C15) ^ wmul(k2 ^ k3, 0xC2B2AE3D27D4EB4F), 0x165667B19E3779F9);
    return 40 * (h >> 48);           // the top 16 bits: HD_BL_N entries
}

// The packed indices of the item (n bytes at a, its words k0..k3) from its
// hash, kept in hd_bl's entry at offset o.
@span(a, n) fn hd_bl_fill(a: u64, n: u64, o: u64, k0: u64, k1: u64, k2: u64, k3: u64) -> u64 {
    let hb = bufaddr(hd_bl_h);
    keccak256(a, n, hb);
    let m = (n << 33) | (((load8(hb) << 8) | load8(hb + 1)) & 2047) | ((((load8(hb + 2) << 8) | load8(hb + 3)) & 2047) << 11) | ((((load8(hb + 4) << 8) | load8(hb + 5)) & 2047) << 22);
    let c = hd_blc();
    if o > HD_BL_B - 40 { exit(99); }
    store64(c + o, k0);
    store64(c + o + 8, k1);
    store64(c + o + 16, k2);
    store64(c + o + 24, k3);
    store64(c + o + 32, m);
    return m;
}

// An address's (20 bytes at a) bloom bits ORed into bl.
@span(bl, 256, a, 20) fn hd_bl_a20(bl: u64, a: u64) -> u64 {
    let k0 = load64(a);
    let k1 = load64(a + 8);
    let k2 = load64(a + 12);
    let o = hd_bl_at(k0, k1, k2, 20);
    let c = hd_blc();
    if o > HD_BL_B - 40 { exit(99); }
    let m = load64(c + o + 32);
    if (m >> 33) != 20 || load64(c + o) != k0 || load64(c + o + 8) != k1 || load64(c + o + 16) != k2 || load64(c + o + 24) != 20 {
        m = hd_bl_fill(a, 20, o, k0, k1, k2, 20);
    }
    return hd_bl_bits(bl, m);
}

// A word's (32 bytes at a: a topic) bloom bits ORed into bl.
@span(bl, 256, a, 32) fn hd_bl_w32(bl: u64, a: u64) -> u64 {
    let k0 = load64(a);
    let k1 = load64(a + 8);
    let k2 = load64(a + 24);
    let k3 = load64(a + 16);
    let tt = k0 == HD_TT0 && k1 == HD_TT1 && k3 == HD_TT2 && k2 == HD_TT3;
    if tt && hd_bl_mt != 0 {
        return hd_bl_bits(bl, hd_bl_mt);
    }
    let o = hd_bl_at(k0, k1, k2, k3);
    let c = hd_blc();
    if o > HD_BL_B - 40 { exit(99); }
    let m = load64(c + o + 32);
    if (m >> 33) != 32 || load64(c + o) != k0 || load64(c + o + 8) != k1 || load64(c + o + 16) != k2 || load64(c + o + 24) != k3 {
        m = hd_bl_fill(a, 32, o, k0, k1, k2, k3);
    }
    if tt {
        hd_bl_mt = m;                // the item's bytes are the topic's: its hash's indices
    }
    return hd_bl_bits(bl, m);
}

// Log k's address and topics (its record, logs.tl) into bl.
@span(bl, 256) fn hd_bl_log(bl: u64, k: u64) -> u64 {
    let o = lg_ro(k);
    if o >= LG_RTOP { exit(99); }
    let ntop = load64(mem_sl(lg_h(), LG_HEAP, o, 24) + 8);
    if ntop > 4 { exit(99); }
    hd_bl_a20(bl, mem_sl(lg_h(), LG_HEAP, o + 24, 20));
    let t = 0;
    while t < ntop fuel 4 {
        hd_bl_w32(bl, mem_sl(lg_h(), LG_HEAP, o + 44 + 32 * t, 32));
        t = t + 1;
    }
    return 0;
}
