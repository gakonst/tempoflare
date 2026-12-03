// The block-only ingest (prefix ig_, its RLP writer ir_): the full-state
// Chain DO core's input. No witnesses, traces, proofs or debug_* calls:
// per block only what any Ethereum JSON-RPC serves,
//   eth_getBlockByNumber(n, true)        the header and the transactions
//   consensus_getFinalization({height})  the block's finalization certificate
//   eth_blockNumber                      the upstream's head (lag, window)
// and, only for a transaction whose JSON this file cannot re-encode
// (a 0x76 with a key authorization or an AA authorization list),
//   eth_getRawTransactionByBlockNumberAndIndex(n, i).
//
// Each block's RLP is rebuilt from the JSON (Tempo's header: general and
// shared gas limits, the millisecond part, the Ethereum header, the
// consensus context; every transaction type: legacy, 0x1, 0x2, 0x4, 0x76
// with secp256k1, P256, WebAuthn, keychain and configurable-account
// signatures). Before the follower sees it, keccak(header) must equal the
// block's hash and keccak(envelope) every transaction's hash; a block that
// fails is never fed (err, retried after a backoff), so the follower checks
// exactly the bytes the certificate signs: it verifies the certificate,
// links the block to its parent, executes it against the store and checks
// state root, receipts root, bloom and gas.
//
// Only finalized blocks are applied (a block is fed once its certificate
// exists), one fetch in flight: block by block at the tip (poll_ms=,
// default 250), up to IG_WMAX a fetch while behind. A block counted bad
// stops the ingest (stopped=<n> in tf_status) unless stop_bad=0: the
// store's commits are irreversible, so later blocks would run on a state
// the chain does not have.
//
// The embedder (src-tl/cf/full.tl, or tests/cf/ingest_step.tl) defines
// cfx_ready() (1 once the state store can import), cs_head_num (the last
// committed block, 0: none), cfp_restore(num) (the follower's parent back
// after a boot, before its first block), cfp_save() (the store's commit:
// the follower's parent, and any block state it still holds, into the
// step's transaction) and cfp_flush_due() (1 when the store must commit
// before it runs another block). The embedder's step machine calls
// ig_init(start, boot) and ig_cfg(len) at tf_init after fol_start,
// ig_tick(now) on TICK, ig_fetched(len, now) on FETCHED and ig_rpc(len)
// on RPC (1 when it wrote the REPLY).
//
// Commits are batched: the ingest commits (this file's record in table
// IG_T, key "i", the RPC's records of the blocks since the last commit
// (tfr_flush, src-tl/cf/rpc.tl; a no-op in cf/norpc.tl), then cfp_save(),
// then one pg_sync()) once commit_blocks=
// blocks ran since the last commit (default 1: every step that imported),
// commit_ms= passed (default 30000), the store asks (cfp_flush_due) or the
// ingest stops. Its record is written only with the store's head, so after
// a reboot both resume at the committed head and the blocks since are
// executed again. commit_blocks= above 1 needs a store that holds a
// committed block's rows across steps (a step between commits writes
// nothing).

@kinds("JSON and line bytes compared as the characters they are");

const IG_WMAX = 32;                    // blocks a fetch asks for while behind (1 + 2 x 32 calls, under 100 a POST)
const IG_RAWQ = 64;                    // raw transactions a fetch asks for
const IG_RETRY_NS = 20000000000;       // a fetch unanswered this long is sent again (cfg retry_ms=)
const IG_POLL_NS = 250000000;          // the poll at the tip (cfg poll_ms=)
const IG_BO_MAX = 32000000000;         // the longest backoff after an upstream refusal (cfg bo_max_ms=)
const IG_BO0 = 1000000000;             // the first backoff (cfg bo_ms=)
const IG_EPOCH = 21600;
const IG_T = 8;                        // the record's pg table
const IG_CN = 16;                      // counters in the record
const IG_RECH = 128;                   // the last hash's offset in the record
const IG_RECB = 160;                   // the bad ring's offset (BR_RECN bytes)
const IG_RECN0 = 376;                  // the record before the identity's fields (still read)
const IG_RECI = 376;                   // the identity's offset: epoch, verified, source, bad, then its 96 bytes
const IG_RECN = 504;
const IG_KMAX = 32;                    // boundary blocks a fetch asks for while proving the identity (1 + 2 x 32 calls)
const IR_CAP = 1048576;                // a block's RLP (vectors.tl RAW_CAP in wasm-tf)
const IR_DEPTH = 8;
const IG_RBCAP = 1048576;              // raw transactions of the block at ig_next
const IG_RMAX = 4096;
const IG_MMAX = 4096;                  // its transactions still missing
const IG_CBMAX = 256;                  // commit_blocks= at most: the RPC's queue of blocks to write (src-tl/cf/rpc.tl tfr_flush)

// ---- JSON keys ----
var ig_keys: [u8; 730] = "parentHash,sha3Uncles,miner,stateRoot,transactionsRoot,receiptsRoot,logsBloom,difficulty,number,gasLimit,gasUsed,timestamp,extraData,mixHash,nonce,baseFeePerGas,withdrawalsRoot,blobGasUsed,excessBlobGas,parentBeaconBlockRoot,requestsHash,mainBlockGeneralGasLimit,sharedGasLimit,timestampMillisPart,consensusContext,epoch,view,parentView,proposer,hash,transactions,uncles,withdrawals,index,validatorIndex,address,amount,type,chainId,gasPrice,gas,to,value,input,v,r,s,yParity,accessList,storageKeys,maxPriorityFeePerGas,maxFeePerGas,authorizationList,calls,nonceKey,validBefore,validAfter,feeToken,feePayerSignature,aaAuthorizationList,keyAuthorization,signature,pubKeyX,pubKeyY,preHash,webauthnData,userAddress,version,certificate,";
const IG_KN = 69;
const IG_KLEN = 730;
var ig_ko: [u64; 69];
var ig_kl: [u64; 69];
const K_PARENT = 0;
const K_DIFF = 7;
const K_NUMBER = 8;
const K_EXTRA = 12;
const K_BASEFEE = 15;
const K_REQHASH = 20;
const K_GENERAL = 21;
const K_SHARED = 22;
const K_MILLIS = 23;
const K_CTX = 24;
const K_EPOCH = 25;
const K_VIEW = 26;
const K_PVIEW = 27;
const K_PROPOSER = 28;
const K_HASH = 29;
const K_TXS = 30;
const K_UNCLES = 31;
const K_WDS = 32;
const K_WINDEX = 33;
const K_WVAL = 34;
const K_ADDRESS = 35;
const K_AMOUNT = 36;
const K_TYPE = 37;
const K_CHAIN = 38;
const K_GASPRICE = 39;
const K_GAS = 40;
const K_TO = 41;
const K_VALUE = 42;
const K_INPUT = 43;
const K_V = 44;
const K_R = 45;
const K_S = 46;
const K_YPAR = 47;
const K_ACL = 48;
const K_SKEYS = 49;
const K_MAXPRIO = 50;
const K_MAXFEE = 51;
const K_AUTHS = 52;
const K_CALLS = 53;
const K_NKEY = 54;
const K_VBEFORE = 55;
const K_VAFTER = 56;
const K_FEETOKEN = 57;
const K_FPSIG = 58;
const K_AAAUTH = 59;
const K_KEYAUTH = 60;
const K_SIG = 61;
const K_PKX = 62;
const K_PKY = 63;
const K_PREHASH = 64;
const K_WADATA = 65;
const K_USER = 66;
const K_VERSION = 67;
const K_CERT = 68;
const K_NONCE = 14;

fn ig_keys_init() -> u64 {
    let k = 0;
    let s = 0;
    let i = 0;
    while i < IG_KLEN && k < IG_KN fuel IG_KLEN {
        if ig_keys[i] == ',' {
            ig_ko[k] = s;
            ig_kl[k] = wsub(i, s);
            k = k + 1;
            s = i + 1;
        }
        i = i + 1;
    }
    return k;
}

// The value of key k in the object at o (TF_NONE: absent).
fn ig_get(o: u64, k: u64) -> u64 {
    if k >= IG_KN || o == TF_NONE {
        return TF_NONE;
    }
    let s = ig_ko[k];
    let n = ig_kl[k];
    if s > IG_KLEN || n > IG_KLEN - s || n == 0 {
        return TF_NONE;
    }
    return cj_get(o, mem_sl(bufaddr(ig_keys), IG_KLEN, s, n), n);
}

// Whether the value at o is JSON null (or absent).
fn ig_null(o: u64) -> u64 {
    return o == TF_NONE || cj_c(o) == 'n';
}

// ---- the RLP writer: ir_b[0 .. ir_n) ----
var ir_b: [u8; 1048576];               // IR_CAP
var ir_n: u64;
var ir_bad: u64;                       // over IR_CAP, a malformed value or a list left open
var ir_st: [u64; 8];                   // IR_DEPTH: open items' starts
@range(IR_DEPTH) var ir_sd: u64;
var ir_w: [u8; 32];

fn ir_reset() -> u64 {
    ir_n = 0;
    ir_bad = 0;
    ir_sd = 0;
    return 0;
}

fn ir_c(c: u64) -> u64 {
    let n = ir_n;
    if n >= IR_CAP {
        ir_bad = 1;
        return 0;
    }
    ir_b[n] = c & 255;
    ir_n = n + 1;
    return 0;
}

// Bytes of v's minimal big-endian form.
@total fn ir_blen(v: u64) -> u64 {
    let l = 0;
    let x = v;
    while x != 0 && l < 8 fuel 8 {
        l = l + 1;
        x = x >> 8;
    }
    return l;
}

// v's l low bytes, big-endian.
fn ir_be(v: u64, l: u64) -> u64 {
    let i = l;
    while i > 0 && i <= 8 fuel 8 {
        i = i - 1;
        ir_c((v >> (8 * i)) & 255);
    }
    return 0;
}

// A string header of n bytes (base 0x80) or a list's (0xc0).
fn ir_hdr(base: u64, n: u64) -> u64 {
    if n < 56 {
        return ir_c(wadd(base, n));
    }
    let l = ir_blen(n);
    ir_c(wadd(base, wadd(55, l)));
    return ir_be(n, l);
}

// The integer v.
fn ir_u64(v: u64) -> u64 {
    if v == 0 {
        return ir_c(0x80);
    }
    if v < 0x80 {
        return ir_c(v);
    }
    let l = ir_blen(v);
    ir_c(0x80 + l);
    return ir_be(v, l);
}

// The hex digits [s, s + n) of the input as bytes (n even), no header.
fn ir_hexraw(s: u64, n: u64) -> u64 {
    if n % 2 != 0 {
        ir_bad = 1;
        return 0;
    }
    let i = 0;
    while i < n && i < TF_IN_CAP fuel TF_IN_CAP {
        let hi = cj_hexv(cj_c(wadd(s, i)));
        let lo = cj_hexv(cj_c(wadd(s, wadd(i, 1))));
        if hi > 15 || lo > 15 {
            ir_bad = 1;
            return 0;
        }
        ir_c(hi * 16 + lo);
        i = i + 2;
    }
    return 0;
}

// The data string at o ("0x" and an even number of digits) as an RLP
// string; null as the empty string.
fn ir_data(o: u64) -> u64 {
    if ig_null(o) == 1 {
        return ir_c(0x80);
    }
    let s = cj_hex(o);
    let n = cj_hn;
    if s == TF_NONE || n % 2 != 0 {
        ir_bad = 1;
        return 0;
    }
    if n == 2 {
        let b = (cj_hexv(cj_c(s)) & 15) * 16 + (cj_hexv(cj_c(wadd(s, 1))) & 15);
        if b < 0x80 {
            return ir_c(b);
        }
    }
    ir_hdr(0x80, n / 2);
    return ir_hexraw(s, n);
}

// The quantity at o ("0x.." or a JSON integer) as an RLP integer; null as 0.
fn ir_qty(o: u64) -> u64 {
    if ig_null(o) == 1 {
        return ir_c(0x80);
    }
    let c = cj_c(o);
    if c >= '0' && c <= '9' {
        let v = cj_num(o);
        if v == TF_NONE {
            ir_bad = 1;
            return 0;
        }
        return ir_u64(v);
    }
    let s = cj_hex(o);
    let n = cj_hn;
    if s == TF_NONE || n == 0 || n > 64 {
        ir_bad = 1;
        return 0;
    }
    // leading zero digits dropped
    let z = 0;
    while z < n && cj_c(wadd(s, z)) == '0' fuel 64 {
        z = z + 1;
    }
    let d = wsub(n, z);
    if d == 0 || d > 64 {
        return ir_c(0x80);
    }
    let nb = (d + 1) / 2;
    let p = wadd(s, z);
    if d % 2 == 1 {
        let b0 = cj_hexv(cj_c(p)) & 15;
        if nb == 1 && b0 < 0x80 {
            return ir_c(b0);
        }
        ir_hdr(0x80, nb);
        ir_c(b0);
        return ir_hexraw(wadd(p, 1), d - 1);
    }
    if nb == 1 {
        let b = (cj_hexv(cj_c(p)) & 15) * 16 + (cj_hexv(cj_c(wadd(p, 1))) & 15);
        if b < 0x80 {
            return ir_c(b);
        }
    }
    ir_hdr(0x80, nb);
    return ir_hexraw(p, d);
}

// The quantity at o as 32 raw big-endian bytes (a signature's r or s).
fn ir_word(o: u64) -> u64 {
    let s = cj_hex(o);
    let n = cj_hn;
    if s == TF_NONE || n > 64 {
        ir_bad = 1;
        return 0;
    }
    let i = 0;
    while i < 32 fuel 32 {
        ir_w[i] = 0;
        i = i + 1;
    }
    let k = 0;
    while k < n && k < 64 fuel 64 {
        let c = cj_hexv(cj_c(wadd(s, wsub(wsub(n, 1), k)))) & 15;
        let at = 31 - k / 2;
        if k % 2 == 0 {
            ir_w[at] = c;
        } else {
            ir_w[at] = ir_w[at] | (c << 4);
        }
        k = k + 1;
    }
    i = 0;
    while i < 32 fuel 32 {
        ir_c(ir_w[i]);
        i = i + 1;
    }
    return 0;
}

// The data string at o's bytes with no header (exactly want of them when want > 0).
fn ir_raw(o: u64, want: u64) -> u64 {
    let s = cj_hex(o);
    let n = cj_hn;
    if s == TF_NONE || (want > 0 && n != wmul(2, want)) {
        ir_bad = 1;
        return 0;
    }
    return ir_hexraw(s, n);
}

fn ir_open() -> u64 {
    let d = ir_sd;
    if d >= IR_DEPTH {
        ir_bad = 1;
        return 0;
    }
    ir_st[d] = ir_n;
    ir_sd = d + 1;
    return 0;
}

// Closes the last open item as a list (str 0) or a string (str 1): its
// payload moves right past its header. Returns the payload's new start.
fn ir_close(str: u64) -> u64 {
    if ir_sd == 0 || ir_sd > IR_DEPTH {
        ir_bad = 1;
        return 0;
    }
    ir_sd = ir_sd - 1;
    let s = ir_st[ir_sd];
    if s > ir_n || ir_n > IR_CAP {
        ir_bad = 1;
        return 0;
    }
    let len = ir_n - s;
    if str == 1 && len == 1 && s < IR_CAP && ir_b[s] < 0x80 {
        return s;
    }
    let h = 1;
    if len >= 56 {
        h = wadd(1, ir_blen(len));
    }
    if h > 9 || ir_n > IR_CAP - 9 {
        ir_bad = 1;
        return 0;
    }
    let k = len;
    while k > 0 fuel IR_CAP {
        k = k - 1;
        let src = wadd(s, k);
        let dst = wadd(src, h);
        if dst >= IR_CAP || src >= IR_CAP {
            ir_bad = 1;
            return 0;
        }
        ir_b[dst] = ir_b[src];
    }
    let base = 0xc0;
    if str == 1 {
        base = 0x80;
    }
    let end = wadd(ir_n, h);
    ir_n = s;
    ir_hdr(base, len);
    ir_n = end;
    return wadd(s, h);
}

// ---- transactions ----

// An access list [{address, storageKeys}] as [[address, [keys]]].
fn ir_acl(o: u64) -> u64 {
    ir_open();
    let e = cj_first(o);
    let it = 0;
    while e != TF_NONE && it < 1048576 fuel 1048576 {
        it = it + 1;
        ir_open();
        ir_data(ig_get(e, K_ADDRESS));
        ir_open();
        let k = cj_first(ig_get(e, K_SKEYS));
        let it2 = 0;
        while k != TF_NONE && it2 < 1048576 fuel 1048576 {
            it2 = it2 + 1;
            ir_data(k);
            k = cj_next(k);
        }
        ir_close(0);
        ir_close(0);
        e = cj_next(e);
    }
    ir_close(0);
    return 0;
}

// The parity of a typed transaction (yParity, else v).
fn ir_par(t: u64) -> u64 {
    let y = ig_get(t, K_YPAR);
    if y == TF_NONE {
        y = ig_get(t, K_V);
    }
    return ir_qty(y);
}

var ig_s_secp: [u8; 9] = "secp256k1";
var ig_s_p256: [u8; 4] = "p256";
var ig_s_wa: [u8; 8] = "webAuthn";
var ig_s_v2: [u8; 2] = "v2";
var ig_vmode: u64;                     // a secp256k1 signature's v byte: 0 27 + parity, 1 the parity

// A primitive signature object's bytes (sig.tl: secp256k1 r s v; P256
// 0x01 r s x y pre_hash; WebAuthn 0x02 data r s x y), no header.
fn ir_prim(o: u64) -> u64 {
    let ty = ig_get(o, K_TYPE);
    if cj_is(ty, bufaddr(ig_s_secp), 9) == 1 {
        ir_word(ig_get(o, K_R));
        ir_word(ig_get(o, K_S));
        let p = cj_num(ig_get(o, K_YPAR));
        if p == TF_NONE {
            p = cj_num(ig_get(o, K_V));
        }
        if p > 1 {
            ir_bad = 1;
            return 0;
        }
        if ig_vmode == 0 {
            return ir_c(27 + p);
        }
        return ir_c(p);
    }
    if cj_is(ty, bufaddr(ig_s_p256), 4) == 1 {
        ir_c(1);
        ir_raw(ig_get(o, K_R), 32);
        ir_raw(ig_get(o, K_S), 32);
        ir_raw(ig_get(o, K_PKX), 32);
        ir_raw(ig_get(o, K_PKY), 32);
        let ph = ig_get(o, K_PREHASH);
        if cj_c(ph) == 't' {
            return ir_c(1);
        }
        return ir_c(0);
    }
    if cj_is(ty, bufaddr(ig_s_wa), 8) == 1 {
        ir_c(2);
        ir_raw(ig_get(o, K_WADATA), 0);
        ir_raw(ig_get(o, K_R), 32);
        ir_raw(ig_get(o, K_S), 32);
        ir_raw(ig_get(o, K_PKX), 32);
        return ir_raw(ig_get(o, K_PKY), 32);
    }
    ir_bad = 1;
    return 0;
}

// A Tempo signature (the JSON rpc_tx.tl writes) as an RLP string: a
// configurable account's (a hex string: 0x05 and its RLP), a keychain's
// (0x03 v1 / 0x04 v2, the user's address, the inner signature) or a
// primitive one.
fn ir_tsig(o: u64) -> u64 {
    ir_open();
    if cj_c(o) == 34 {
        ir_c(5);
        ir_raw(o, 0);
    } else {
        let u = ig_get(o, K_USER);
        if u != TF_NONE {
            if cj_is(ig_get(o, K_VERSION), bufaddr(ig_s_v2), 2) == 1 {
                ir_c(4);
            } else {
                ir_c(3);
            }
            ir_raw(u, 20);
            let inner = ig_get(o, K_SIG);
            if cj_c(inner) == 34 {
                ir_c(5);
                ir_raw(inner, 0);
            } else {
                ir_prim(inner);
            }
        } else {
            ir_prim(o);
        }
    }
    ir_close(1);
    return 0;
}

// The fields of a 0x76 transaction t; 1 when one is not re-encodable here
// (a key authorization, an AA authorization list).
fn ir_t76(t: u64) -> u64 {
    if ig_null(ig_get(t, K_KEYAUTH)) == 0 || cj_first(ig_get(t, K_AAAUTH)) != TF_NONE {
        return 1;
    }
    ir_qty(ig_get(t, K_CHAIN));
    ir_qty(ig_get(t, K_MAXPRIO));
    ir_qty(ig_get(t, K_MAXFEE));
    ir_qty(ig_get(t, K_GAS));
    ir_open();
    let c = cj_first(ig_get(t, K_CALLS));
    let it = 0;
    while c != TF_NONE && it < 1048576 fuel 1048576 {
        it = it + 1;
        ir_open();
        ir_data(ig_get(c, K_TO));
        ir_qty(ig_get(c, K_VALUE));
        ir_data(ig_get(c, K_INPUT));
        ir_close(0);
        c = cj_next(c);
    }
    ir_close(0);
    ir_acl(ig_get(t, K_ACL));
    ir_qty(ig_get(t, K_NKEY));
    ir_qty(ig_get(t, K_NONCE));
    ir_qty(ig_get(t, K_VBEFORE));
    ir_qty(ig_get(t, K_VAFTER));
    ir_data(ig_get(t, K_FEETOKEN));
    let fp = ig_get(t, K_FPSIG);
    if ig_null(fp) == 1 {
        ir_c(0x80);
    } else {
        ir_open();
        ir_par(fp);
        ir_qty(ig_get(fp, K_R));
        ir_qty(ig_get(fp, K_S));
        ir_close(0);
    }
    ir_open();
    ir_close(0);
    ir_tsig(ig_get(t, K_SIG));
    return 0;
}

var ig_tx_h: [u8; 32];
var ig_got_h: [u8; 32];

// Transaction t (JSON) as its block's list holds it (legacy: the list;
// typed: a string of type || rlp), at ir_n. 0 when its envelope hashes to
// its "hash", else 1 with ir_n back where it was.
fn ig_tx1(t: u64) -> u64 {
    let s0 = ir_n;
    let d0 = ir_sd;
    let ty = cj_num(ig_get(t, K_TYPE));
    if ty == TF_NONE {
        ty = 0;
    }
    let es = s0;
    if ty == 0 {
        ir_open();
        ir_qty(ig_get(t, K_NONCE));
        ir_qty(ig_get(t, K_GASPRICE));
        ir_qty(ig_get(t, K_GAS));
        ir_data(ig_get(t, K_TO));
        ir_qty(ig_get(t, K_VALUE));
        ir_data(ig_get(t, K_INPUT));
        ir_qty(ig_get(t, K_V));
        ir_qty(ig_get(t, K_R));
        ir_qty(ig_get(t, K_S));
        ir_close(0);
    } else if ty == 1 || ty == 2 || ty == 4 || ty == 0x76 {
        ir_open();
        ir_c(ty);
        ir_open();
        let un = 0;
        if ty == 0x76 {
            un = ir_t76(t);
        } else {
            ir_qty(ig_get(t, K_CHAIN));
            ir_qty(ig_get(t, K_NONCE));
            if ty == 1 {
                ir_qty(ig_get(t, K_GASPRICE));
            } else {
                ir_qty(ig_get(t, K_MAXPRIO));
                ir_qty(ig_get(t, K_MAXFEE));
            }
            ir_qty(ig_get(t, K_GAS));
            ir_data(ig_get(t, K_TO));
            ir_qty(ig_get(t, K_VALUE));
            ir_data(ig_get(t, K_INPUT));
            ir_acl(ig_get(t, K_ACL));
            if ty == 4 {
                ir_open();
                let a = cj_first(ig_get(t, K_AUTHS));
                let it = 0;
                while a != TF_NONE && it < 65536 fuel 65536 {
                    it = it + 1;
                    ir_open();
                    ir_qty(ig_get(a, K_CHAIN));
                    ir_data(ig_get(a, K_ADDRESS));
                    ir_qty(ig_get(a, K_NONCE));
                    ir_par(a);
                    ir_qty(ig_get(a, K_R));
                    ir_qty(ig_get(a, K_S));
                    ir_close(0);
                    a = cj_next(a);
                }
                ir_close(0);
            }
            ir_par(t);
            ir_qty(ig_get(t, K_R));
            ir_qty(ig_get(t, K_S));
        }
        ir_close(0);
        es = ir_close(1);
        if un == 1 {
            ir_n = s0;
            ir_sd = d0;
            ir_bad = 0;
            return 1;
        }
    } else {
        return 1;
    }
    if ir_bad == 1 || ir_sd != d0 || es > ir_n || ir_n > IR_CAP {
        ir_n = s0;
        ir_sd = d0;
        ir_bad = 0;
        return 1;
    }
    if ig_w32(ig_get(t, K_HASH), bufaddr(ig_tx_h)) == 0 {
        ir_n = s0;
        return 1;
    }
    let hl = wsub(ir_n, es);
    keccak256(mem_sl(bufaddr(ir_b), IR_CAP, es, hl), hl, bufaddr(ig_got_h));
    if mem_eq(bufaddr(ig_got_h), bufaddr(ig_tx_h), 32) == 0 {
        ir_n = s0;
        return 1;
    }
    return 0;
}

// Transaction t: the JSON, both v encodings of a secp256k1 signature.
fn ig_tx(t: u64) -> u64 {
    ig_vmode = 0;
    if ig_tx1(t) == 0 {
        return 0;
    }
    ig_vmode = 1;
    let r = ig_tx1(t);
    ig_vmode = 0;
    return r;
}

// The 32-byte data string at o into d: 1, or 0.
@span(d, 32) fn ig_w32(o: u64, d: u64) -> u64 {
    let s = cj_hex(o);
    if s == TF_NONE || cj_hn != 64 {
        return 0;
    }
    let i = 0;
    while i < 32 fuel 32 {
        let hi = cj_hexv(cj_c(wadd(s, 2 * i))) & 255;
        let lo = cj_hexv(cj_c(wadd(s, 2 * i + 1))) & 255;
        if hi > 15 || lo > 15 {
            return 0;
        }
        store8(d + i, hi * 16 + lo);
        i = i + 1;
    }
    return 1;
}

// ---- raw transactions of the block at ig_next ----
var ig_rb: [u8; 1048576];              // IG_RBCAP
var ig_rbn: u64;
var ig_rblk: u64;                      // the block they belong to
@range(IG_RMAX) var ig_rn: u64;
var ig_ri: [u64; 4096];                // IG_RMAX: the tx index
var ig_ro: [u64; 4096];
var ig_rl: [u64; 4096];
@range(IG_MMAX) var ig_mn: u64;                        // missing: indices to fetch raw
var ig_mi: [u64; 4096];                // IG_MMAX

fn ig_raw_reset(num: u64) -> u64 {
    ig_rblk = num;
    ig_rbn = 0;
    ig_rn = 0;
    ig_mn = 0;
    return 0;
}

fn ig_raw_find(i: u64) -> u64 {
    let k = 0;
    while k < ig_rn && k < IG_RMAX fuel IG_RMAX {
        if ig_ri[k] == i {
            return k;
        }
        k = k + 1;
    }
    return TF_NONE;
}

// A raw answer (the hex string at o) for tx index i whose hash is h32: kept
// when it hashes to h32.
@span(h32, 32) fn ig_raw_add(i: u64, o: u64, h32: u64) -> u64 {
    if ig_raw_find(i) != TF_NONE || ig_rn >= IG_RMAX {
        return 0;
    }
    let s = cj_hex(o);
    let n = cj_hn;
    if s == TF_NONE || n % 2 != 0 || n == 0 {
        return 0;
    }
    let nb = n / 2;
    let at = ig_rbn;
    if at > IG_RBCAP || nb > IG_RBCAP - at {
        return 0;
    }
    let k = 0;
    while k < nb && k < IG_RBCAP fuel IG_RBCAP {
        let hi = cj_hexv(cj_c(wadd(s, 2 * k))) & 15;
        let lo = cj_hexv(cj_c(wadd(s, 2 * k + 1))) & 15;
        let q = wadd(at, k);
        if q >= IG_RBCAP {
            return 0;
        }
        ig_rb[q] = hi * 16 + lo;
        k = k + 1;
    }
    keccak256(mem_sl(bufaddr(ig_rb), IG_RBCAP, at, nb), nb, bufaddr(ig_got_h));
    if mem_eq(bufaddr(ig_got_h), h32, 32) == 0 {
        return 0;
    }
    ig_ri[ig_rn] = i;
    ig_ro[ig_rn] = at;
    ig_rl[ig_rn] = nb;
    ig_rn = ig_rn + 1;
    ig_rbn = wadd(at, nb);
    return 1;
}

// Raw transaction k into the block's list (typed: as a string).
fn ig_raw_put(k: u64) -> u64 {
    if k >= ig_rn || k >= IG_RMAX {
        ir_bad = 1;
        return 0;
    }
    let o = ig_ro[k];
    let n = ig_rl[k];
    if o >= IG_RBCAP || n > IG_RBCAP - o || n == 0 {
        ir_bad = 1;
        return 0;
    }
    if ig_rb[o] < 0x80 {
        ir_hdr(0x80, n);
    }
    let i = 0;
    while i < n && i < IG_RBCAP fuel IG_RBCAP {
        let q = wadd(o, i);
        if q >= IG_RBCAP {
            ir_bad = 1;
            return 0;
        }
        ir_c(ig_rb[q]);
        i = i + 1;
    }
    return 0;
}

// ---- a block ----
var ig_bh: [u8; 32];                   // the block's hash (JSON)
var ig_ntx: u64;

// The block JSON at b into ir_b[0 .. ir_n): 0 ok (keccak(header) is its
// hash, every transaction its hash), 1 not rebuildable (ig_herr: what), 2
// transactions missing (ig_mi[0 .. ig_mn), to fetch raw; with raw 0 none
// are looked up).
var ig_herr: u64;                      // 1 malformed, 2 header hash, 3 uncles, 4 too big

// The header of the block JSON at b rebuilt into ir_b (inside the block's
// open list): 0 when keccak(header) is the block's hash (ig_bh), else 1
// (ig_herr). Transactions are not read, so eth_getBlockByNumber(n, false)
// answers too.
fn ig_bhdr(b: u64) -> u64 {
    ir_reset();
    ig_herr = 0;
    if ig_w32(ig_get(b, K_HASH), bufaddr(ig_bh)) == 0 {
        ig_herr = 1;
        return 1;
    }
    if cj_first(ig_get(b, K_UNCLES)) != TF_NONE {
        ig_herr = 3;
        return 1;
    }
    ir_open();
    // the header: Tempo's fields around the Ethereum header
    ir_open();
    ir_qty(ig_get(b, K_GENERAL));
    ir_qty(ig_get(b, K_SHARED));
    ir_qty(ig_get(b, K_MILLIS));
    ir_open();
    let k = 0;
    while k <= K_REQHASH fuel 32 {
        let v = ig_get(b, k);
        if v == TF_NONE {
            if k < K_BASEFEE {
                ig_herr = 1;
                return 1;
            }
            break;
        }
        if (k >= K_DIFF && k <= 11) || k == K_BASEFEE || k == 17 || k == 18 {
            ir_qty(v);
        } else {
            ir_data(v);
        }
        k = k + 1;
    }
    ir_close(0);
    let cx = ig_get(b, K_CTX);
    if ig_null(cx) == 0 {
        ir_open();
        ir_qty(ig_get(cx, K_EPOCH));
        ir_qty(ig_get(cx, K_VIEW));
        ir_qty(ig_get(cx, K_PVIEW));
        ir_data(ig_get(cx, K_PROPOSER));
        ir_close(0);
    }
    let hs = ir_close(0);
    if ir_bad == 1 || hs < 1 || hs > ir_n {
        ig_herr = 1;
        return 1;
    }
    // keccak over the header item (its header byte(s) included)
    let h0 = ir_st[1];
    let hl = wsub(ir_n, h0);
    if h0 > ir_n {
        ig_herr = 1;
        return 1;
    }
    keccak256(mem_sl(bufaddr(ir_b), IR_CAP, h0, hl), hl, bufaddr(ig_got_h));
    if mem_eq(bufaddr(ig_got_h), bufaddr(ig_bh), 32) == 0 {
        ig_herr = 2;
        return 1;
    }
    return 0;
}

fn ig_build(b: u64, num: u64, raw: u64) -> u64 {
    if ig_bhdr(b) != 0 {
        return 1;
    }
    // the transactions
    ir_open();
    let txs = ig_get(b, K_TXS);
    let t = cj_first(txs);
    let i = 0;
    let miss = 0;
    if raw == 1 && ig_rblk != num {
        ig_raw_reset(num);
    }
    ig_mn = 0;
    while t != TF_NONE && i < 1048576 fuel 1048576 {
        if cj_c(t) != '{' {
            ig_herr = 1;
            return 1;
        }
        if ig_tx(t) != 0 {
            let r = TF_NONE;
            if raw == 1 {
                r = ig_raw_find(i);
            }
            if r != TF_NONE {
                ig_raw_put(r);
            } else {
                miss = 1;
                if ig_mn < IG_MMAX {
                    ig_mi[ig_mn] = i;
                    ig_mn = ig_mn + 1;
                }
            }
        }
        i = i + 1;
        t = cj_next(t);
    }
    ig_ntx = i;
    ir_close(0);
    // ommers (none), withdrawals when the block has the field
    ir_c(0xc0);
    let wd = ig_get(b, K_WDS);
    if wd != TF_NONE {
        ir_open();
        let w = cj_first(wd);
        let it = 0;
        while w != TF_NONE && it < 65536 fuel 65536 {
            it = it + 1;
            ir_open();
            ir_qty(ig_get(w, K_WINDEX));
            ir_qty(ig_get(w, K_WVAL));
            ir_data(ig_get(w, K_ADDRESS));
            ir_qty(ig_get(w, K_AMOUNT));
            ir_close(0);
            w = cj_next(w);
        }
        ir_close(0);
    }
    ir_close(0);
    if ir_bad == 1 || ir_sd != 0 {
        ig_herr = 4;
        return 1;
    }
    if miss == 1 {
        return 2;
    }
    return 0;
}

// ---- the follower's lines ----
var ig_li: u64;

fn ig_lc(c: u64) -> u64 {
    let n = ig_li;
    if n >= IN_CAP - 1 {
        return 0;
    }
    inb[n] = c & 255;
    ig_li = n + 1;
    return 0;
}

fn ig_ldec(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        fo_dd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = 20 - n;
    while j < 20 fuel 20 {
        ig_lc(fo_dd[j]);
        j = j + 1;
    }
    return 0;
}

var ig_hexd: [u8; 16] = "0123456789abcdef";

// "B <num> 0x<hash> <ntx>"
fn ig_line_b(num: u64) -> u64 {
    ig_li = 0;
    ig_lc('B');
    ig_lc(' ');
    ig_ldec(num);
    ig_lc(' ');
    ig_lc('0');
    ig_lc('x');
    let i = 0;
    while i < 32 fuel 32 {
        ig_lc(ig_hexd[(ig_bh[i] >> 4) & 15]);
        ig_lc(ig_hexd[ig_bh[i] & 15]);
        i = i + 1;
    }
    ig_lc(' ');
    ig_ldec(ig_ntx);
    return fo_run(ig_li);
}

// "<c> " and the n hex digits of the input from s.
fn ig_line_hex(c: u64, s: u64, n: u64) -> u64 {
    if n >= IN_CAP - 3 {
        return 1;
    }
    ig_li = 0;
    ig_lc(c);
    ig_lc(' ');
    let i = 0;
    while i < n && i < IN_CAP fuel IN_CAP {
        ig_lc(cj_c(wadd(s, i)));
        i = i + 1;
    }
    fo_run(ig_li);
    return 0;
}

// "R <hex of ir_b[0 .. ir_n)>"
fn ig_line_r() -> u64 {
    let n = ir_n;
    if n > IR_CAP || 2 * n + 3 >= IN_CAP {
        return 1;
    }
    inb[0] = 'R';
    inb[1] = ' ';
    let i = 0;
    while i < n && i < IR_CAP fuel IR_CAP {
        let b = ir_b[i];
        let q = 2 + 2 * i;
        if q + 1 >= IN_CAP {
            return 1;
        }
        inb[q] = ig_hexd[(b >> 4) & 15];
        inb[q + 1] = ig_hexd[b & 15];
        i = i + 1;
    }
    fo_run(2 + 2 * n);
    return 0;
}

// ---- the counters and the record (table IG_T, key "i") ----
var ig_cnt: [u64; 16];                 // next, ok, bad, err, fin_ok, fin_desc, blocks, txs, last, last_us, last_txs, last_lag_ms, posts, calls, raw_txs, stopped
var ig_last_hash: [u8; 32];
var ig_rec: [u8; 504];                 // IG_RECN
var ig_key: [u8; 1] = "i";
var ig_line: [u8; 1024];
var ig_linen: u64;
var ig_lastok: u64;                    // the last blk line was all ok

// One "blk" line fo_out[s..e): counters, the bad ring, the last line.
fn ig_blk(s: u64, e: u64) -> u64 {
    if e > FO_CAP || s + 4 > e {
        return 0;
    }
    let num = fo_odec(s + 4, e);
    let ok = 1;
    let fin = 0;
    br_begin();
    let i = s;
    let field = 0;
    while i < e && i < FO_CAP fuel FO_CAP {
        if fo_out[i] == '=' {
            field = field + 1;
            // fields: txs link hdr body txroot senders exec gas rcpt bloom state fin code us lag
            if field >= 3 && field <= 12 {
                let v0 = 0;
                let v1 = 0;
                if i + 2 < e {
                    v0 = fo_out[i + 1];
                    v1 = fo_out[i + 2];
                }
                if br_field(field - 3, v0, v1) != 0 {
                    ok = 0;
                }
                if field == 12 {
                    if v0 == 'o' && v1 == 'k' {
                        fin = 1;
                    } else if v0 == 'd' && v1 == 'e' {
                        fin = 2;
                    }
                }
            }
            if field == 1 {
                ig_cnt[10] = fo_odec(i + 1, e);
                ig_cnt[7] = wadd(ig_cnt[7], ig_cnt[10]);
            }
            if field == 14 {
                ig_cnt[9] = fo_odec(i + 1, e);
            }
            if field == 15 {
                ig_cnt[11] = fo_odec(i + 1, e);
            }
        }
        i = i + 1;
    }
    br_end(num);
    ig_cnt[6] = wadd(ig_cnt[6], 1);
    if ok == 1 {
        ig_cnt[1] = wadd(ig_cnt[1], 1);
    } else {
        ig_cnt[2] = wadd(ig_cnt[2], 1);
    }
    ig_lastok = ok;
    if fin == 1 {
        ig_cnt[4] = wadd(ig_cnt[4], 1);
    } else if fin == 2 {
        ig_cnt[5] = wadd(ig_cnt[5], 1);
    }
    ig_cnt[8] = num;
    let n = wsub(e, s);
    if n > 1024 {
        n = 1024;
    }
    let k = 0;
    while k < n && k < 1024 fuel 1024 {
        let q = s + k;
        if q >= FO_CAP {
            break;
        }
        ig_line[k] = fo_out[q];
        k = k + 1;
    }
    ig_linen = k;
    return ok;
}

// A decimal at fo_out[s..e).
@total fn fo_odec(s: u64, e: u64) -> u64 {
    let v = 0;
    let i = s;
    let d = 0;
    while i < e && i < FO_CAP && d < 20 fuel 20 {
        d = d + 1;
        let c = fo_out[i];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
    }
    return v;
}

// The follower's output since the last drain: blk lines counted, every
// other line but x, y and T lines logged. Returns the blk lines seen
// (ig_lastok the last one's verdict).
fn ig_drain() -> u64 {
    fo_flush();
    let n = fo_n;
    if n > FO_CAP {
        n = FO_CAP;
    }
    let s = 0;
    let e = 0;
    let nb = 0;
    while e < n && e < FO_CAP fuel FO_CAP {
        if fo_out[e] == 10 {
            nb = wadd(nb, ig_one_line(s, e));
            s = e + 1;
        }
        e = e + 1;
    }
    if s < n {
        nb = wadd(nb, ig_one_line(s, n));
    }
    fo_n = 0;
    return nb;
}

// One output line fo_out[s..e): 1 when it is a blk line (counted), logged
// unless it is an x, y or T line.
fn ig_one_line(s: u64, e: u64) -> u64 {
    if e > FO_CAP || s >= e {
        return 0;
    }
    let r = 0;
    let c = fo_out[s];
    let c1 = 0;
    let c2 = 0;
    let c3 = 0;
    if s + 3 < FO_CAP {
        c1 = fo_out[s + 1];
        c2 = fo_out[s + 2];
        c3 = fo_out[s + 3];
    }
    if e > wadd(s, 4) && c == 'b' && c1 == 'l' && c2 == 'k' && c3 == ' ' {
        ig_blk(s, e);
        r = 1;
    }
    if c != 'x' && c != 'y' && c != 'T' {
        let k = e - s;
        tf_log(mem_sl(bufaddr(fo_out), FO_CAP, s, k), k);
    }
    return r;
}

fn ig_save() -> u64 {
    ig_id_sync();
    let r = bufaddr(ig_rec);
    let i = 0;
    while i < IG_CN fuel IG_CN {
        tf_put_le64(mem_sl(r, IG_RECN, 8 * i, 8), ig_cnt[i]);
        i = i + 1;
    }
    mem_copy(mem_sl(r, IG_RECN, IG_RECH, 32), bufaddr(ig_last_hash), 32);
    br_save(mem_sl(r, IG_RECN, IG_RECB, BR_RECN));
    tf_put_le64(mem_sl(r, IG_RECN, IG_RECI, 8), ig_ide);
    tf_put_le64(mem_sl(r, IG_RECN, IG_RECI + 8, 8), ig_idn);
    tf_put_le64(mem_sl(r, IG_RECN, IG_RECI + 16, 8), ig_ids);
    tf_put_le64(mem_sl(r, IG_RECN, IG_RECI + 24, 8), ig_idbad);
    mem_copy(mem_sl(r, IG_RECN, IG_RECI + 32, 96), bufaddr(ig_idb), 96);
    pg_put(IG_T, bufaddr(ig_key), 1, r, IG_RECN);
    tfr_flush();
    cfp_save();
    pg_sync();
    return 0;
}

fn ig_load() -> u64 {
    let r = bufaddr(ig_rec);
    let n = pg_get(IG_T, bufaddr(ig_key), 1, r, IG_RECN);
    let i = 0;
    while i < IG_CN fuel IG_CN {
        ig_cnt[i] = 0;
        i = i + 1;
    }
    br_reset();
    ig_ide = NFIN_ANCHOR_EPOCH;
    ig_idn = 0;
    ig_ids = 0;
    ig_idbad = 0;
    if n == IG_RECN || n == IG_RECN0 {
        i = 0;
        while i < IG_CN fuel IG_CN {
            ig_cnt[i] = tf_le64(mem_sl(r, IG_RECN, 8 * i, 8));
            i = i + 1;
        }
        mem_copy(bufaddr(ig_last_hash), mem_sl(r, IG_RECN, IG_RECH, 32), 32);
        br_load(mem_sl(r, IG_RECN, IG_RECB, BR_RECN));
    }
    // the last proven identity (a record from before it has none: proven again from the anchor)
    if n == IG_RECN {
        ig_idn = tf_le64(mem_sl(r, IG_RECN, IG_RECI + 8, 8));
        ig_idbad = tf_le64(mem_sl(r, IG_RECN, IG_RECI + 24, 8));
        if tf_le64(mem_sl(r, IG_RECN, IG_RECI + 16, 8)) == 1 {
            ig_ide = tf_le64(mem_sl(r, IG_RECN, IG_RECI, 8));
            ig_ids = 1;
            mem_copy(bufaddr(ig_idb), mem_sl(r, IG_RECN, IG_RECI + 32, 96), 96);
            nfin_set(ig_ide, bufaddr(ig_idb));
        }
    }
    return 0;
}

// ---- the fetch ----
var ig_boot: u64;
var ig_gen: u64;
var ig_next: u64;                      // the next block to import
var ig_head: u64;                      // the upstream's head (eth_blockNumber), 0: not known
var ig_ft: u64;                        // the fetch in flight: sent at (0: none)
var ig_w: u64;                         // blocks the fetch in flight asked for
var ig_wcap: u64;                      // blocks a fetch may ask for now (halved on a too-big answer)
var ig_wmax: u64;
var ig_poll_ns: u64;
var ig_retry_ns: u64;                  // retry_ms=: a fetch unanswered this long is sent again
var ig_bo0: u64;                       // bo_ms=: the first backoff
var ig_bomax: u64;                     // bo_max_ms=: the longest
var ig_bo: u64;
var ig_hold: u64;
var ig_kneed: u64;                     // the fetch in flight proves the identity (boundary blocks, no blocks)
var ig_ide: u64;                       // the epoch whose identity is proven (from the anchor's epoch on)
var ig_idn: u64;                       // boundary blocks proven (by the walk, or followed)
var ig_ids: u64;                       // ig_ide's identity: 0 the anchor (nfin_anchor), 1 from the chain (ig_idb)
var ig_idbad: u64;                     // boundary blocks refused (header hash, certificate, outcome)
var ig_idb: [u8; 96];                  // ig_ide's identity when from the chain
var ig_kw: u64;                        // boundary blocks the walk's fetch in flight asked for
var ig_kc: [u8; 4096];                 // a boundary block's certificate
var ig_id_us: u64;                     // the walk's certificate checks: total and largest (us, this instance)
var ig_id_usmax: u64;
var ig_id_nv: u64;
var ig_kbo: u64;                       // the backoff after a refused boundary (doubles: a 200 answer does not reset it)
var ig_ready: u64;                     // started (the store was ready)
var ig_start: u64;
var ig_stop_bad: u64;
var ig_par: u64;                       // a boot's first block: the follower's parent restored first
var ig_rawq: u64;                      // the fetch in flight asks raw transactions of ig_next
var ig_rawgot: u64;                    // raw transactions its answer added
var ig_unc: u64;                       // blocks run since the last commit
var ig_ctime: u64;                     // the last commit (ns)
var ig_cblocks: u64;                   // commit_blocks=
var ig_cms: u64;                       // commit_ms= (as ns)
var ig_l_rpc0: [u8; 22] = "{\"jsonrpc\":\"2.0\",\"id\":";
var ig_l_meth: [u8; 11] = ",\"method\":\"";
var ig_l_par: [u8; 11] = "\",\"params\":";
var ig_l_bn: [u8; 15] = "eth_blockNumber";
var ig_l_gbn: [u8; 20] = "eth_getBlockByNumber";
var ig_l_fin: [u8; 25] = "consensus_getFinalization";
var ig_l_raw: [u8; 42] = "eth_getRawTransactionByBlockNumberAndIndex";
var ig_l_true: [u8; 7] = "\",true]";
var ig_l_false: [u8; 8] = "\",false]";
var ig_l_height: [u8; 11] = "[{\"height\":";
var ig_l_hend: [u8; 2] = "}]";
var ig_l_empty: [u8; 2] = "[]";
var ig_l_ix: [u8; 3] = "\",\"";
var ig_l_end1: [u8; 2] = "\"]";
var ig_calls: u64;

@span(m, mn) fn ig_call(id: u64, m: u64, mn: u64) -> u64 {
    if ig_calls > 0 {
        tf_rec_u8(',');
    }
    ig_calls = wadd(ig_calls, 1);
    tf_rec_mem(bufaddr(ig_l_rpc0), 22);
    tf_rec_dec(id);
    tf_rec_mem(bufaddr(ig_l_meth), 11);
    tf_rec_mem(m, mn);
    return tf_rec_mem(bufaddr(ig_l_par), 11);
}

// ["0x<n><tail>
@span(t, tn) fn ig_num(n: u64, t: u64, tn: u64) -> u64 {
    tf_rec_u8('[');
    tf_rec_u8(34);
    tf_rec_hex(n);
    return tf_rec_mem(t, tn);
}

// The fetch: the head, the identity's boundary block (once), blocks
// ig_next .. + w - 1 with their certificates (ids 16 + 2j, 17 + 2j), and
// raw transactions ig_mi of ig_next (ids 100000 + index).
fn ig_send(now: u64) -> u64 {
    if fc_rpcn == 0 || ig_ready == 0 {
        return 0;
    }
    if now < ig_hold {
        tf_emit_alarm(ig_hold);
        return 0;
    }
    let w = 1;
    if ig_head >= ig_next {
        w = wadd(wsub(ig_head, ig_next), 1);
    }
    if w > ig_wcap {
        w = ig_wcap;
    }
    if w == 0 {
        w = 1;
    }
    ig_rawq = 0;
    if ig_mn > 0 && ig_rblk == ig_next {
        w = 1;
        ig_rawq = 1;
    }
    if tf_rec_open(TF_ACT_FETCH) == 0 {
        return 0;
    }
    ig_gen = wadd(ig_gen, 1);
    tf_rec_mem(bufaddr(fc_rpc), fc_rpcn);
    tf_rec_u8('#');
    tf_rec_dec(ig_boot);
    tf_rec_u8('.');
    tf_rec_dec(ig_gen);
    tf_rec_u8('.');
    tf_rec_u8('0');
    tf_rec_u8(0);
    tf_rec_u8('[');
    ig_calls = 0;
    ig_call(1, bufaddr(ig_l_bn), 15);
    tf_rec_mem(bufaddr(ig_l_empty), 2);
    tf_rec_u8('}');
    ig_kneed = ig_id_need();
    if ig_kneed == 1 {
        // the walk: boundary blocks ig_ide + 1 .. with their certificates (ids 200000 + 2k, 200001 + 2k), no blocks
        let kw = wsub(ig_next / IG_EPOCH, ig_ide);
        if kw > ig_wcap {
            kw = ig_wcap;
        }
        if kw > IG_KMAX {
            kw = IG_KMAX;
        }
        if kw == 0 {
            kw = 1;
        }
        let k = 0;
        while k < kw && k < IG_KMAX fuel IG_KMAX {
            let bn = wsub(wmul(wadd(wadd(ig_ide, k), 1), IG_EPOCH), 1);
            ig_call(wadd(200000, wmul(2, k)), bufaddr(ig_l_gbn), 20);
            ig_num(bn, bufaddr(ig_l_false), 8);
            tf_rec_u8('}');
            ig_call(wadd(200001, wmul(2, k)), bufaddr(ig_l_fin), 25);
            tf_rec_mem(bufaddr(ig_l_height), 11);
            tf_rec_dec(bn);
            tf_rec_mem(bufaddr(ig_l_hend), 2);
            tf_rec_u8('}');
            k = k + 1;
        }
        w = kw;
        ig_kw = kw;
        ig_rawq = 0;
        tf_rec_u8(']');
        if tf_rec_close() == 1 {
            ig_ft = now;
            ig_w = w;
            ig_cnt[12] = wadd(ig_cnt[12], 1);
            ig_cnt[13] = wadd(ig_cnt[13], ig_calls);
        }
        tf_emit_alarm(wadd(now, IG_RETRY_NS));
        return 0;
    }
    let j = 0;
    while j < w && j < IG_WMAX fuel IG_WMAX {
        let n = wadd(ig_next, j);
        ig_call(wadd(16, wmul(2, j)), bufaddr(ig_l_gbn), 20);
        ig_num(n, bufaddr(ig_l_true), 7);
        tf_rec_u8('}');
        ig_call(wadd(17, wmul(2, j)), bufaddr(ig_l_fin), 25);
        tf_rec_mem(bufaddr(ig_l_height), 11);
        tf_rec_dec(n);
        tf_rec_mem(bufaddr(ig_l_hend), 2);
        tf_rec_u8('}');
        j = j + 1;
    }
    if ig_rawq == 1 {
        let k = 0;
        let q = 0;
        while k < ig_mn && k < IG_MMAX && q < IG_RAWQ fuel IG_MMAX {
            let i = ig_mi[k];
            if ig_raw_find(i) == TF_NONE {
                ig_call(wadd(100000, i), bufaddr(ig_l_raw), 42);
                ig_num(ig_next, bufaddr(ig_l_ix), 3);
                tf_rec_hex(i);
                tf_rec_mem(bufaddr(ig_l_end1), 2);
                tf_rec_u8('}');
                q = q + 1;
            }
            k = k + 1;
        }
    }
    tf_rec_u8(']');
    if tf_rec_close() == 1 {
        ig_ft = now;
        ig_w = w;
        ig_cnt[12] = wadd(ig_cnt[12], 1);
        ig_cnt[13] = wadd(ig_cnt[13], ig_calls);
    }
    tf_emit_alarm(wadd(now, ig_rt()));
    return 0;
}

// The retry time of the fetch in flight: retry_ms= for the tip's poll (one
// block), at least IG_RETRY_NS for a catch-up window, whose parts wait for
// the host's pacer and take seconds.
@total fn ig_rt() -> u64 {
    if ig_w > 1 && ig_retry_ns < IG_RETRY_NS {
        return IG_RETRY_NS;
    }
    return ig_retry_ns;
}

// A retried fetch to the log: "ig_err <why> <status> <block>" (why: 1 too
// big, 2 not 200, 3 malformed answer, 4 a header that does not hash to the
// block's hash, 5 a block not rebuildable, 6 uncles, 7 raw transactions
// asked and none served).
var ig_eb: [u8; 13] = "ig_err w sss ";
var ig_ebuf: [u8; 64];
fn ig_ferr(why: u64, st: u64, num: u64) -> u64 {
    ig_cnt[3] = wadd(ig_cnt[3], 1);
    ig_eb[7] = '0' + why % 10;
    ig_eb[9] = '0' + (st / 100) % 10;
    ig_eb[10] = '0' + (st / 10) % 10;
    ig_eb[11] = '0' + st % 10;
    let i = 0;
    while i < 13 fuel 13 {
        ig_ebuf[i] = ig_eb[i];
        i = i + 1;
    }
    let n = 0;
    let x = num;
    while n < 20 fuel 20 {
        fo_dd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = 20 - n;
    let k = 13;
    while j < 20 && k < 64 fuel 20 {
        ig_ebuf[k] = fo_dd[j];
        j = j + 1;
        k = k + 1;
    }
    tf_log(bufaddr(ig_ebuf), k);
    return 0;
}

// The block's payload came before its certificate: "ig_seen <n>" to the
// log, once a block, so the host can time the block from the first answer
// that carried it (host/worker.js E2E, docs/E2E.md). The block is not
// kept: it is fetched again with its certificate.
var ig_seen_n: u64;
var ig_sb: [u8; 32] = "ig_seen ";
fn ig_seen(num: u64) -> u64 {
    if num == ig_seen_n {
        return 0;
    }
    ig_seen_n = num;
    let n = 0;
    let x = num;
    while n < 20 fuel 20 {
        fo_dd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = 20 - n;
    let k = 8;
    while j < 20 && k < 32 fuel 20 {
        ig_sb[k] = fo_dd[j];
        j = j + 1;
        k = k + 1;
    }
    tf_log(bufaddr(ig_sb), k);
    return 0;
}

// Again after a backoff that starts at bo_ms= and doubles up to bo_max_ms=.
fn ig_backoff(now: u64) -> u64 {
    ig_ft = 0;
    if ig_bo == 0 {
        ig_bo = ig_bo0;
    } else if ig_bo < ig_bomax / 2 {
        ig_bo = ig_bo * 2;
    } else {
        ig_bo = ig_bomax;
    }
    ig_hold = wadd(now, ig_bo);
    tf_emit_alarm(ig_hold);
    return 0;
}

var ig_w_burst: [u8; 5] = "burst";
fn ig_over_burst(len: u64) -> u64 {
    let b = tf_ev_body_off(len);
    let n = tf_ev_body_len(len);
    if n > 512 {
        n = 512;
    }
    let i = 0;
    while i + 5 <= n && i < 512 fuel 512 {
        if tf_in_eq(wadd(b, i), bufaddr(ig_w_burst), 5) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- the identity ----
// A certificate is checked against the network identity (BLS group key) of
// its epoch, which the DKG outcome in the extra data of the epoch's
// boundary block (the last block of the epoch before) gives. The trust
// root is the identity compiled into node/fin.tl for presto (nfin_anchor,
// from epoch NFIN_ANCHOR_EPOCH). Nothing from the upstream is learned
// until it is proven: for each epoch e from the last proven one up to the
// next block's, the boundary block (e + 1) * IG_EPOCH - 1 is fetched with
// its certificate; its header rebuilt from the JSON must hash to its hash,
// and its certificate must verify (nfin_verify) against e's proven
// identity; only then is its outcome learned (the follower's K line) as
// e + 1's. The last proven (epoch, identity) is kept in the record, so a
// boot proves only the boundaries since the last commit. While following,
// the follower learns the next epoch's outcome from the boundary block it
// verified and executed (ig_id_sync picks it up).

// ig_ide forward to the next block's epoch when the follower learned its identity.
fn ig_id_sync() -> u64 {
    let ep = ig_next / IG_EPOCH;
    if ep <= ig_ide {
        return 0;
    }
    let s = nfin_find(ep);
    if s >= NFIN_SLOTS {
        return 0;
    }
    mem_copy(bufaddr(ig_idb), mem_sl(nfin_idsp(), NFIN_IDB, 96 * s, 96), 96);
    ig_ide = ep;
    ig_ids = 1;
    ig_idn = wadd(ig_idn, 1);
    return 1;
}

// 1 when the next block's epoch has no proven identity yet (presto only:
// the anchor's chain).
fn ig_id_need() -> u64 {
    ig_id_sync();
    if nfin_chain != 4217 {
        return 0;
    }
    let ep = ig_next / IG_EPOCH;
    if ep > ig_ide && ep > NFIN_ANCHOR_EPOCH {
        return 1;
    }
    return 0;
}

// The bare (or 0x) hex certificate at o into ig_kc: its length, 0 if malformed.
fn ig_kcert(o: u64) -> u64 {
    let s = cj_hex_bare(o);
    let n = cj_hn;
    if s == TF_NONE {
        s = cj_hex(o);
        n = cj_hn;
    }
    if s == TF_NONE || n == 0 || n % 2 != 0 || n / 2 > 4095 {
        return 0;
    }
    let k = 0;
    while k < n / 2 && k < 4096 fuel 4096 {
        let hi = cj_hexv(cj_c(wadd(s, 2 * k)));
        let lo = cj_hexv(cj_c(wadd(s, 2 * k + 1)));
        if hi > 15 || lo > 15 {
            return 0;
        }
        ig_kc[k] = hi * 16 + lo;
        k = k + 1;
    }
    return n / 2;
}

// Boundary k of the walk's answer, block bn = (e + 1) * IG_EPOCH - 1: 0
// proven and its outcome learned as e + 1's, 1 not answered (again after a
// backoff), 3 refused (never learned).
fn ig_bnd(root: u64, k: u64, e: u64, bn: u64, st: u64) -> u64 {
    let b = cj_result(root, wadd(200000, wmul(2, k)));
    let f = cj_result(root, wadd(200001, wmul(2, k)));
    if b == TF_NONE || f == TF_NONE || cj_num(ig_get(b, K_NUMBER)) != bn {
        ig_ferr(3, st, bn);
        return 1;
    }
    if ig_bhdr(b) != 0 {
        ig_ferr(8, st, bn);
        return 3;
    }
    let cn = ig_kcert(ig_get(f, K_CERT));
    if cn == 0 {
        ig_ferr(9, st, bn);
        return 3;
    }
    // the follower's round order kept: a walk behind the rounds it already verified
    // (an identity it could not learn while following) checks against nothing older
    let s0 = nfin_seen;
    let e0 = nfin_r_epoch;
    let v0 = nfin_r_view;
    if s0 == 1 && e0 >= e {
        nfin_seen = 0;
    }
    let t0 = fol_now_us();
    let v = nfin_verify(mem_sl(bufaddr(ig_kc), 4096, 0, cn), cn, bufaddr(ig_bh), bn, IG_EPOCH);
    let dt = wsub(fol_now_us(), t0);
    ig_id_us = wadd(ig_id_us, dt);
    ig_id_nv = wadd(ig_id_nv, 1);
    if dt > ig_id_usmax {
        ig_id_usmax = dt;
    }
    if s0 == 1 && (nfin_seen == 0 || e0 > nfin_r_epoch || (e0 == nfin_r_epoch && v0 > nfin_r_view)) {
        nfin_seen = 1;
        nfin_r_epoch = e0;
        nfin_r_view = v0;
    }
    if v != 0 {
        ig_ferr(9, st, bn);
        return 3;
    }
    // proven: the block is the chain's; its outcome is the next epoch's identity
    let x = cj_hex(ig_get(b, K_EXTRA));
    if x == TF_NONE || cj_hn >= IN_CAP - 3 {
        ig_ferr(9, st, bn);
        return 3;
    }
    ig_line_hex('K', x, cj_hn);
    ig_drain();
    let s = nfin_find(wadd(e, 1));
    if s >= NFIN_SLOTS || nfin_o_epoch != wadd(e, 1) {
        ig_ferr(9, st, bn);
        return 3;
    }
    mem_copy(bufaddr(ig_idb), mem_sl(nfin_idsp(), NFIN_IDB, 96 * s, 96), 96);
    ig_ide = wadd(e, 1);
    ig_ids = 1;
    ig_idn = wadd(ig_idn, 1);
    return 0;
}

// The walk's answer: its boundaries in order, each proven before the next.
fn ig_walk(root: u64, st: u64, now: u64) -> u64 {
    ig_kneed = 0;
    let r = 0;
    let k = 0;
    let got = 0;
    while k < ig_kw && k < IG_KMAX fuel IG_KMAX {
        let e = ig_ide;
        let bn = wsub(wmul(wadd(e, 1), IG_EPOCH), 1);
        r = ig_bnd(root, k, e, bn, st);
        if r != 0 {
            break;
        }
        got = got + 1;
        k = k + 1;
    }
    if r == 3 {
        ig_idbad = wadd(ig_idbad, 1);
    }
    // what was proven is committed (with nothing else pending: blocks run since
    // the last commit are committed with their own), so a boot goes on from it
    if (got > 0 || r == 3) && ig_unc == 0 {
        ig_save();
    }
    if r == 3 {
        ig_bo = ig_kbo;
        ig_backoff(now);
        ig_kbo = ig_bo;
        return 0;
    }
    if r != 0 {
        return ig_backoff(now);
    }
    ig_kbo = 0;
    if ig_wcap < ig_wmax {
        ig_wcap = wadd(ig_wcap, 1);
    }
    return ig_send(now);
}

// Block j of the answer (number n): rebuilt and fed. 0 imported, 1 not
// available yet (no block or no certificate), 2 waiting for raw
// transactions, 3 an error (logged, counted).
fn ig_one(root: u64, j: u64, n: u64, st: u64) -> u64 {
    let b = cj_result(root, wadd(16, wmul(2, j)));
    let f = cj_result(root, wadd(17, wmul(2, j)));
    if b != TF_NONE && f == TF_NONE {
        ig_seen(n);
    }
    if b == TF_NONE || f == TF_NONE {
        return 1;
    }
    if cj_num(ig_get(b, K_NUMBER)) != n {
        ig_ferr(3, st, n);
        return 3;
    }
    let cs = cj_hex_bare(ig_get(f, K_CERT));
    let cn = cj_hn;
    if cs == TF_NONE {
        cs = cj_hex(ig_get(f, K_CERT));
        cn = cj_hn;
    }
    if cs == TF_NONE || cn == 0 || cn > 8192 {
        ig_ferr(3, st, n);
        return 3;
    }
    // raw answers for this block (j 0 only)
    if j == 0 && ig_rawq == 1 && ig_rblk == n {
        let t = cj_first(ig_get(b, K_TXS));
        let i = 0;
        while t != TF_NONE && i < 1048576 fuel 1048576 {
            let r = cj_result(root, wadd(100000, i));
            if r != TF_NONE && ig_w32(ig_get(t, K_HASH), bufaddr(ig_tx_h)) == 1 {
                if ig_raw_add(i, r, bufaddr(ig_tx_h)) == 1 {
                    ig_cnt[14] = wadd(ig_cnt[14], 1);
                    ig_rawgot = wadd(ig_rawgot, 1);
                }
            }
            i = i + 1;
            t = cj_next(t);
        }
    }
    let raw = 0;
    if j == 0 {
        raw = 1;
    }
    let r = ig_build(b, n, raw);
    if r == 2 {
        if j == 0 {
            if ig_rblk != n {
                ig_raw_reset(n);
                // ig_build filled ig_mi before the reset: build again to list them
                ig_build(b, n, 1);
            }
            return 2;
        }
        return 1;
    }
    if r != 0 {
        if ig_herr == 2 {
            ig_ferr(4, st, n);
        } else if ig_herr == 3 {
            ig_ferr(6, st, n);
        } else {
            ig_ferr(5, st, n);
        }
        return 3;
    }
    if ig_par == 1 {
        ig_par = 0;
        cfp_restore(n);
    }
    ig_line_b(n);
    ig_line_hex('Z', cs, cn);
    if ig_line_r() != 0 {
        ig_ferr(5, st, n);
        return 3;
    }
    let nb = ig_drain();
    mem_copy(bufaddr(ig_last_hash), bufaddr(ig_bh), 32);
    ig_next = wadd(n, 1);
    ig_cnt[0] = ig_next;
    ig_raw_reset(ig_next);
    if nb > 0 && ig_lastok == 0 && ig_stop_bad == 1 {
        ig_cnt[15] = n;
    }
    return 0;
}

// A FETCHED event.
fn ig_fetched(len: u64, now: u64) -> u64 {
    if tf_ev_fetched_ok(len) == 0 || ig_ready == 0 {
        return 0;
    }
    let st = tf_ev_word(len);
    let un = tf_ev_nlen(len);
    let h = 8;
    let ue = wadd(8, un);
    let d = 0;
    while h < ue && d < TF_URL_CAP && tf_in8(h) != '#' fuel TF_URL_CAP {
        h = h + 1;
        d = d + 1;
    }
    if h >= ue {
        return 0;
    }
    let boot = ig_udec(wadd(h, 1), ue);
    let gen = ig_udec(wadd(ig_up, 1), ue);
    if boot != ig_boot || gen != ig_gen || ig_ft == 0 {
        return 0;
    }
    ig_ft = 0;
    if st == 429 && ig_over_burst(len) == 1 {
        st = TF_ST_TOOBIG;
    }
    if st == TF_ST_TOOBIG {
        ig_ferr(1, st, ig_next);
        ig_wcap = wadd(ig_w, 1) / 2;
        if ig_w <= 1 {
            ig_wcap = 1;
            return ig_backoff(now);
        }
        return ig_send(now);
    }
    if st != 200 {
        ig_ferr(2, st, ig_next);
        return ig_backoff(now);
    }
    ig_bo = 0;
    cj_set(len);
    let root = cj_ws(tf_ev_body_off(len));
    let hd = cj_num(cj_result(root, 1));
    if hd != TF_NONE && hd > ig_head {
        ig_head = hd;
    }
    if ig_kneed == 1 {
        return ig_walk(root, st, now);
    }
    let got = 0;
    let wait = 0;
    let rq = ig_rawq;
    ig_rawgot = 0;
    let j = 0;
    while j < ig_w && j < IG_WMAX && ig_cnt[15] == 0 fuel IG_WMAX {
        if cfp_flush_due() == 1 {
            break;
        }
        let r = ig_one(root, j, wadd(ig_next, 0), st);
        if r == 0 {
            got = got + 1;
        } else {
            wait = r;
            break;
        }
        j = j + 1;
    }
    if ig_wcap < ig_wmax && wait != 3 {
        ig_wcap = wadd(ig_wcap, 1);
    }
    if got > 0 {
        ig_unc = wadd(ig_unc, got);
        ig_commit(now, 0);
    }
    if ig_cnt[15] != 0 {
        return 0;
    }
    if wait == 3 {
        return ig_backoff(now);
    }
    // raw transactions asked and none came (not served, or not hashing to
    // the block's): again after a backoff, not at once
    if wait == 2 && rq == 1 && ig_rawgot == 0 && got == 0 {
        ig_ferr(7, st, ig_next);
        return ig_backoff(now);
    }
    if wait == 2 || (got > 0 && ig_head >= ig_next) {
        return ig_send(now);
    }
    tf_emit_alarm(wadd(now, ig_poll_at(now)));
    return 0;
}

var ig_up: u64;
@total fn ig_udec(o: u64, end: u64) -> u64 {
    let v = 0;
    let i = o;
    let d = 0;
    while i < end && d < 20 fuel 20 {
        let c = tf_in8(i);
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
        d = d + 1;
    }
    ig_up = i;
    if d == 0 {
        return TF_NONE;
    }
    return v;
}

// Starts once the store is ready: at the store's head + 1, else the
// record's next, else start=.
fn ig_begin() -> u64 {
    if cfx_ready() == 0 {
        return 0;
    }
    ig_ready = 1;
    if cs_head_num > 0 {
        ig_next = wadd(cs_head_num, 1);
    } else if ig_cnt[0] > 0 {
        ig_next = ig_cnt[0];
    } else {
        ig_next = ig_start;
    }
    ig_cnt[0] = ig_next;
    ig_raw_reset(ig_next);
    return 1;
}

// The commit when it is due (force 1: whenever blocks are uncommitted).
fn ig_commit(now: u64, force: u64) -> u64 {
    if ig_unc == 0 {
        return 0;
    }
    if force == 1 || ig_unc >= ig_cblocks || now >= wadd(ig_ctime, ig_cms) || cfp_flush_due() == 1 || ig_cnt[15] != 0 {
        ig_save();
        ig_unc = 0;
        ig_ctime = now;
        return 1;
    }
    return 0;
}

// A TICK: a commit past commit_ms, the fetch again when it was lost, else
// the next poll.
fn ig_tick(now: u64) -> u64 {
    if ig_ready == 0 && ig_begin() == 0 {
        tf_emit_alarm(wadd(now, 1000000000));
        return 0;
    }
    ig_commit(now, 0);
    if ig_cnt[15] != 0 {
        return 0;
    }
    if ig_ft != 0 && now < wadd(ig_ft, ig_rt()) {
        tf_emit_alarm(wadd(ig_ft, ig_rt()));
        return 0;
    }
    ig_ft = 0;
    return ig_send(now);
}

var ig_s_poll: [u8; 7] = "poll_ms";
var ig_s_ahead: [u8; 5] = "ahead";
var ig_s_stop: [u8; 8] = "stop_bad";
var ig_s_cblk: [u8; 13] = "commit_blocks";
var ig_s_cms: [u8; 9] = "commit_ms";
var ig_s_retry: [u8; 8] = "retry_ms";
var ig_s_bo: [u8; 5] = "bo_ms";
var ig_s_bomax: [u8; 9] = "bo_max_ms";
var ig_l_c: [u8; 6] = "C 4217";
var ig_l_e: [u8; 7] = "E 21600";

// At tf_init (after fol_start), the config at tf_in() of n bytes:
// poll_ms= (the poll at the tip), ahead= (blocks a fetch while behind,
// 1..32), stop_bad= (0: go on past a bad block), commit_blocks= (1..256),
// commit_ms= (100..600000), retry_ms= (200..600000: a fetch unanswered
// this long is sent again; default 20000), bo_ms= (10..60000: the first
// backoff after an upstream refusal; default 1000) and bo_max_ms=
// (10..600000, at least bo_ms; default 32000); a catch-up window (more than
// one block) waits at least 20 s whatever retry_ms= says. At the tip a lost or hung
// fetch stalls the follower for retry_ms, and a refusal for the backoffs:
// a low-lag deploy sets them near the host's fetch timeout and hedge. rpc= and start= are follow.tl's (fc_rpc,
// fc_start).
fn ig_init(start: u64, boot: u64) -> u64 {
    ig_keys_init();
    ig_boot = boot;
    ig_gen = 0;
    ig_head = 0;
    ig_ft = 0;
    ig_w = 0;
    ig_bo = 0;
    ig_hold = 0;
    ig_kneed = 0;
    ig_kw = 0;
    ig_id_us = 0;
    ig_id_usmax = 0;
    ig_id_nv = 0;
    ig_kbo = 0;
    ig_ready = 0;
    ig_par = 1;
    ig_rawq = 0;
    ig_start = start;
    ig_poll_ns = IG_POLL_NS;
    ig_retry_ns = IG_RETRY_NS;
    ig_bo0 = IG_BO0;
    ig_bomax = IG_BO_MAX;
    ig_wmax = IG_WMAX;
    ig_wcap = IG_WMAX;
    ig_stop_bad = 1;
    ig_unc = 0;
    ig_ctime = tf_now();
    ig_cblocks = 1;
    ig_cms = 30000000000;
    ig_p2pn = 0;
    ig_p2p_at = 0;
    ig_p2p_poll_ns = IG_P2P_POLL_NS;
    ig_load();
    fo_line(bufaddr(ig_l_c), 6);
    fo_line(bufaddr(ig_l_e), 7);
    fo_flush();
    fo_n = 0;
    ig_begin();
    return 0;
}

// The config's own keys (called by the embedder's tf_init with the config's length).
fn ig_cfg(n: u64) -> u64 {
    let pm = tf_cfg_num(n, bufaddr(ig_s_poll), 7, 0);
    if pm >= 20 && pm <= 600000 {
        ig_poll_ns = wmul(pm, 1000000);
    }
    let a = tf_cfg_num(n, bufaddr(ig_s_ahead), 5, 0);
    if a >= 1 && a <= IG_WMAX {
        ig_wmax = a;
    }
    ig_wcap = ig_wmax;
    if tf_cfg_find(n, bufaddr(ig_s_stop), 8) != TF_NONE && tf_cfg_num(n, bufaddr(ig_s_stop), 8, 1) == 0 {
        ig_stop_bad = 0;
    }
    let cb = tf_cfg_num(n, bufaddr(ig_s_cblk), 13, 0);
    if cb >= 1 && cb <= IG_CBMAX {
        ig_cblocks = cb;
    }
    let cm = tf_cfg_num(n, bufaddr(ig_s_cms), 9, 0);
    if cm >= 100 && cm <= 600000 {
        ig_cms = wmul(cm, 1000000);
    }
    let pp = tf_cfg_num(n, bufaddr(ig_s_p2pp), 11, 0);
    if pp >= 20 && pp <= 600000 {
        ig_p2p_poll_ns = wmul(pp, 1000000);
    }
    let rm = tf_cfg_num(n, bufaddr(ig_s_retry), 8, 0);
    if rm >= 200 && rm <= 600000 {
        ig_retry_ns = wmul(rm, 1000000);
    }
    let bm = tf_cfg_num(n, bufaddr(ig_s_bo), 5, 0);
    if bm >= 10 && bm <= 60000 {
        ig_bo0 = wmul(bm, 1000000);
    }
    let bx = tf_cfg_num(n, bufaddr(ig_s_bomax), 9, 0);
    if bx >= 10 && bx <= 600000 {
        ig_bomax = wmul(bx, 1000000);
    }
    if ig_bomax < ig_bo0 {
        ig_bomax = ig_bo0;
    }
    return 0;
}

// ---- blocks from peers ("#p2p") ----
//
// The host's Peer DO (host/worker.js) runs tempolang's p2p_fetch
// (net/p2p_fetch.tl, scripts/cf-p2p-core.sh) on devp2p eth/68 and tempo/1
// and hands the Chain DO its vector lines as an RPC event: "#p2p\n", then
// per block "B <n> 0x<hash> <ntx>", "Z <certificate hex>" (when a peer
// gossiped that block's own certificate) and "R 0x<raw block hex>". A
// block is fed to the follower exactly as a fetched one is (the same B, Z
// and R lines, so the same checks: header hash, parent link, body,
// transactions root, senders, certificate, execution, state root,
// receipts, bloom, gas) and only when it is the ingest's next block, has
// its own certificate and the follower holds the epoch's identity (the
// proven boundary block, ig_id_need); anything else is skipped, and the poll
// fetches it. A block fed here invalidates the fetch in flight (ig_gen),
// so its late answer is dropped, and while peers deliver (the last one
// under IG_P2P_FRESH_NS ago) the poll at the tip waits p2p_poll_ms=
// (default 2000) instead of poll_ms=: the RPC is the fallback. The reply
// is "next=<ig_next> fed=<blocks fed> p2p=<blocks fed from peers ever>".
const IG_P2P_POLL_NS = 2000000000;
const IG_P2P_FRESH_NS = 5000000000;
var ig_s_p2p: [u8; 5] = "#p2p\n";
var ig_s_p2pp: [u8; 11] = "p2p_poll_ms";
var ig_p2pn: u64;                      // blocks fed from peers (this boot)
var ig_p2p_at: u64;                    // the last one (ns)
var ig_p2p_poll_ns: u64;
var ig_p2ph: [u8; 32];                 // the B line's hash
var ig_s_pnext: [u8; 5] = "next=";
var ig_s_pfed: [u8; 5] = " fed=";
var ig_s_pp2p: [u8; 5] = " p2p=";

// The poll's delay at the tip: p2p_poll_ms= while peers deliver.
fn ig_poll_at(now: u64) -> u64 {
    if ig_p2p_at != 0 && now < wadd(ig_p2p_at, IG_P2P_FRESH_NS) && ig_p2p_poll_ns > ig_poll_ns {
        return ig_p2p_poll_ns;
    }
    return ig_poll_ns;
}

// A hex digit's value, 16 when it is not one.
@total fn ig_nib(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

// "0x" and 64 hex digits at tf_in[o..e) into ig_p2ph: 1 when well formed.
fn ig_p2p_hash(o: u64, e: u64) -> u64 {
    if wadd(o, 66) > e || tf_in8(o) != '0' || tf_in8(wadd(o, 1)) != 'x' {
        return 0;
    }
    let i = 0;
    while i < 32 fuel 32 {
        let h = ig_nib(tf_in8(wadd(o, 2 + 2 * i)));
        let l = ig_nib(tf_in8(wadd(o, 3 + 2 * i)));
        if h > 15 || l > 15 {
            return 0;
        }
        ig_p2ph[i] = h * 16 + l;
        i = i + 1;
    }
    return 1;
}

fn ig_p2p_reply(fed: u64) -> u64 {
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 1;
    }
    tf_rec_mem(bufaddr(ig_s_pnext), 5);
    tf_rec_dec(ig_next);
    tf_rec_mem(bufaddr(ig_s_pfed), 5);
    tf_rec_dec(fed);
    tf_rec_mem(bufaddr(ig_s_pp2p), 5);
    tf_rec_dec(ig_p2pn);
    tf_rec_close();
    return 1;
}

// A "#p2p" event of len bytes: its blocks fed when each is the next one.
fn ig_p2p(len: u64, now: u64) -> u64 {
    if ig_ready == 0 && ig_begin() == 0 {
        return ig_p2p_reply(0);
    }
    let fed = 0;
    let take = 0;                      // in a B line's block that is ig_next
    let n = 0;
    let bo = 0;
    let be = 0;
    let zo = 0;
    let ze = 0;
    let o = 5;
    let it = 0;
    while o < len && it < TF_IN_CAP fuel TF_IN_CAP {
        it = it + 1;
        let e = tf_cfg_end(o, len);
        let c = tf_in8(o);
        if c == 'B' && wadd(o, 2) < e {
            take = 0;
            zo = 0;
            ze = 0;
            if ig_cnt[15] == 0 && ig_id_need() == 0 {
                if cfp_flush_due() == 1 {
                    ig_commit(now, 1);
                }
                n = ig_udec(wadd(o, 2), e);
                if n == ig_next && ig_up < e && ig_p2p_hash(wadd(ig_up, 1), e) == 1 {
                    take = 1;
                    bo = o;
                    be = e;
                }
            }
        } else if c == 'Z' && take == 1 {
            zo = o;
            ze = e;
        } else if c == 'R' && take == 1 && ze > zo {
            take = 0;
            if ig_par == 1 {
                ig_par = 0;
                cfp_restore(n);
            }
            fo_line_in(bo, wsub(be, bo));
            fo_line_in(zo, wsub(ze, zo));
            fo_line_in(o, wsub(e, o));
            let nb = ig_drain();
            mem_copy(bufaddr(ig_last_hash), bufaddr(ig_p2ph), 32);
            ig_next = wadd(n, 1);
            ig_cnt[0] = ig_next;
            ig_raw_reset(ig_next);
            if n > ig_head {
                ig_head = n;
            }
            if nb > 0 && ig_lastok == 0 && ig_stop_bad == 1 {
                ig_cnt[15] = n;
            }
            ig_unc = wadd(ig_unc, 1);
            ig_p2pn = wadd(ig_p2pn, 1);
            fed = wadd(fed, 1);
            ig_commit(now, 0);
        }
        o = wadd(e, 1);
    }
    if fed > 0 {
        ig_p2p_at = now;
        // the poll's answer in flight is for blocks fed here: dropped
        ig_gen = wadd(ig_gen, 1);
        ig_ft = 0;
        tf_emit_alarm(wadd(now, ig_poll_at(now)));
    }
    return ig_p2p_reply(fed);
}

// ---- RPC ----
var ig_k_method: [u8; 6] = "method";
var ig_m_status: [u8; 9] = "tf_status";
var ig_m_bn: [u8; 15] = "eth_blockNumber";
var ig_r_res: [u8; 10] = ",\"result\":";
const IG_SNN = 204;
var ig_s_names: [u8; 204] = "ok,bad,err,fin_ok,fin_desc,blocks,txs,import_us,next,head,lag_blocks,lag_ms,last_txs,posts,calls,raw_txs,stopped,wcap,uncommitted,fin_us_avg,fin_us_max,id_epoch,id_verified,id_bad,id_us_avg,id_us_max,p2p,";
var ig_s_idsrc: [u8; 13] = "\"id_source\":\"";
var ig_s_anchor: [u8; 6] = "anchor";
var ig_s_chain: [u8; 5] = "chain";
var ig_s_rlp: [u8; 5] = "#rlp\n";

fn ig_name(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < IG_SNN && n < k fuel IG_SNN {
        if ig_s_names[i] == ',' {
            n = n + 1;
        }
        i = i + 1;
    }
    tf_rec_u8(',');
    tf_rec_u8(34);
    while i < IG_SNN && ig_s_names[i] != ',' fuel IG_SNN {
        tf_rec_u8(ig_s_names[i]);
        i = i + 1;
    }
    tf_rec_u8(34);
    return tf_rec_u8(':');
}

// "#rlp\n<block JSON>": the block rebuilt, as "<code> <herr> <ntx> <missing>
// <rlp hex>" (code: ig_build's; the offline gate tests/cf/ingest_rlp.sh).
fn ig_rlp(len: u64) -> u64 {
    cj_set(len);
    let b = cj_ws(5);
    ig_raw_reset(TF_NONE);
    let r = ig_build(b, 0, 0);
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 1;
    }
    tf_rec_dec(r);
    tf_rec_u8(' ');
    tf_rec_dec(ig_herr);
    tf_rec_u8(' ');
    tf_rec_dec(ig_ntx);
    tf_rec_u8(' ');
    tf_rec_dec(ig_mn);
    tf_rec_u8(' ');
    if r != 1 || ig_herr == 4 {
        let i = 0;
        while i < ir_n && i < IR_CAP fuel IR_CAP {
            tf_rec_u8(ig_hexd[(ir_b[i] >> 4) & 15]);
            tf_rec_u8(ig_hexd[ir_b[i] & 15]);
            i = i + 1;
        }
    }
    tf_rec_close();
    return 1;
}

// "#fin\n{"k": K, "number": n, "hash": "0x..", "certificate": ".."}": the
// certificate checked K times (at most 10,000) against its epoch's identity,
// as a block's is (the identity's line table cached), the follower's round
// order kept as it was: "<ok> <bad>". For host/worker.js /_tf/finbench,
// which times it across I/O (a Durable Object's clock does not move during
// compute, so the core's own now() cannot).
var ig_s_fin: [u8; 5] = "#fin\n";
var ig_k_k: [u8; 1] = "k";
fn ig_finb(len: u64) -> u64 {
    cj_set(len);
    let o = cj_ws(5);
    let k = cj_num(cj_get(o, bufaddr(ig_k_k), 1));
    if k == TF_NONE || k > 10000 {
        k = 0;
    }
    let num = cj_num(ig_get(o, K_NUMBER));
    let cn = ig_kcert(ig_get(o, K_CERT));
    let ok = 0;
    let bad = 0;
    if num != TF_NONE && cn > 0 && ig_w32(ig_get(o, K_HASH), bufaddr(ig_bh)) == 1 {
        let s0 = nfin_seen;
        let e0 = nfin_r_epoch;
        let v0 = nfin_r_view;
        let i = 0;
        while i < k && i < 10000 fuel 10000 {
            nfin_seen = 0;
            if nfin_verify(mem_sl(bufaddr(ig_kc), 4096, 0, cn), cn, bufaddr(ig_bh), num, IG_EPOCH) == 0 {
                ok = ok + 1;
            } else {
                bad = bad + 1;
            }
            i = i + 1;
        }
        nfin_seen = s0;
        nfin_r_epoch = e0;
        nfin_r_view = v0;
    }
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 1;
    }
    tf_rec_dec(ok);
    tf_rec_u8(' ');
    tf_rec_dec(bad);
    tf_rec_close();
    return 1;
}

// tf_status, eth_blockNumber, the #rlp feed and #fin: 1 when it wrote the REPLY.
fn ig_rpc(len: u64) -> u64 {
    if len >= 5 && tf_in_eq(0, bufaddr(ig_s_rlp), 5) == 1 {
        return ig_rlp(len);
    }
    if len >= 5 && tf_in_eq(0, bufaddr(ig_s_fin), 5) == 1 {
        return ig_finb(len);
    }
    if len >= 5 && tf_in_eq(0, bufaddr(ig_s_p2p), 5) == 1 {
        return ig_p2p(len, tf_now());
    }
    cj_set(len);
    let root = cj_ws(0);
    let m = cj_get(root, bufaddr(ig_k_method), 6);
    let st = cj_is(m, bufaddr(ig_m_status), 9);
    let bn = cj_is(m, bufaddr(ig_m_bn), 15);
    if st == 0 && bn == 0 {
        return 0;
    }
    let id = cj_get(root, bufaddr(cj_k_id), 2);
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 1;
    }
    tf_rec_mem(bufaddr(ig_l_rpc0), 22);
    if id == TF_NONE {
        tf_rec_u8('n');
        tf_rec_u8('u');
        tf_rec_u8('l');
        tf_rec_u8('l');
    } else {
        let e = cj_skip(id);
        if e > id {
            tf_rec_in(id, e - id);
        }
    }
    tf_rec_mem(bufaddr(ig_r_res), 10);
    if bn == 1 {
        // the head the state reads answer at: the store's last block when
        // it is past the ingest's own (blocks fed by "#lines", a boot
        // before the first block), else the ingest's height
        let hb = ig_cnt[8];
        if cs_head_num > hb {
            hb = cs_head_num;
        }
        tf_rec_u8(34);
        tf_rec_hex(hb);
        tf_rec_u8(34);
        tf_rec_u8('}');
        tf_rec_close();
        return 1;
    }
    tf_rec_u8('{');
    tf_rec_u8(34);
    tf_rec_u8('h');
    tf_rec_u8('e');
    tf_rec_u8('i');
    tf_rec_u8('g');
    tf_rec_u8('h');
    tf_rec_u8('t');
    tf_rec_u8(34);
    tf_rec_u8(':');
    tf_rec_dec(ig_cnt[8]);
    tf_rec_u8(',');
    tf_rec_u8(34);
    tf_rec_u8('h');
    tf_rec_u8('a');
    tf_rec_u8('s');
    tf_rec_u8('h');
    tf_rec_u8(34);
    tf_rec_u8(':');
    tf_rec_u8(34);
    tf_rec_u8('0');
    tf_rec_u8('x');
    let i = 0;
    while i < 32 fuel 32 {
        tf_rec_u8(ig_hexd[(ig_last_hash[i] >> 4) & 15]);
        tf_rec_u8(ig_hexd[ig_last_hash[i] & 15]);
        i = i + 1;
    }
    tf_rec_u8(34);
    let k = 0;
    while k < 27 fuel 27 {
        ig_name(k);
        let v = 0;
        if k <= 6 {
            v = ig_cnt[k + 1];
        } else if k == 7 {
            v = ig_cnt[9];
        } else if k == 8 {
            v = ig_next;
        } else if k == 9 {
            v = ig_head;
        } else if k == 10 {
            v = wsub(ig_head, ig_cnt[8]);
            if ig_head < ig_cnt[8] {
                v = 0;
            }
        } else if k == 11 {
            v = ig_cnt[11];
        } else if k == 12 {
            v = ig_cnt[10];
        } else if k <= 16 {
            v = ig_cnt[k - 1];
        } else if k == 17 {
            v = ig_wcap;
        } else if k == 18 {
            v = ig_unc;
        } else if k == 19 {
            // the follower's certificate checks of blocks (this instance)
            let nf = wadd(n_fin_ok, n_fin_bad);
            if nf > 0 {
                v = fin_us / nf;
            }
        } else if k == 20 {
            v = fin_us_max;
        } else if k == 21 {
            v = ig_ide;
        } else if k == 22 {
            v = ig_idn;
        } else if k == 23 {
            v = ig_idbad;
        } else if k == 24 {
            if ig_id_nv > 0 {
                v = ig_id_us / ig_id_nv;
            }
        } else if k == 25 {
            v = ig_id_usmax;
        } else {
            v = ig_p2pn;
        }
        tf_rec_dec(v);
        k = k + 1;
    }
    tf_rec_u8(',');
    tf_rec_mem(bufaddr(ig_s_idsrc), 13);
    if ig_ids == 1 {
        tf_rec_mem(bufaddr(ig_s_chain), 5);
    } else {
        tf_rec_mem(bufaddr(ig_s_anchor), 6);
    }
    tf_rec_u8(34);
    br_status();
    hs_status();                               // cf/hist.tl
    tf_rec_u8(',');
    tf_rec_u8(34);
    tf_rec_u8('l');
    tf_rec_u8('a');
    tf_rec_u8('s');
    tf_rec_u8('t');
    tf_rec_u8(34);
    tf_rec_u8(':');
    tf_rec_u8(34);
    i = 0;
    while i < ig_linen && i < 1024 fuel 1024 {
        let c = ig_line[i];
        if c != 34 && c != 92 && c >= 32 {
            tf_rec_u8(c);
        }
        i = i + 1;
    }
    tf_rec_u8(34);
    tf_rec_u8('}');
    tf_rec_u8('}');
    tf_rec_close();
    return 1;
}
