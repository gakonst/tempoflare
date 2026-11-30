// Replay gate over a live Tempo devnet (consensus/devnet_fixtures.tl): the
// finalization certificates of 4 live validators (of 5; tempo v1.18.3, T13,
// epoch 0), as consensus_getFinalization served them, through a passive
// voter (consensus/simplex.tl, n = 5, observer index 5, elector V1 as T12+
// uses) with BLS verification (consensus/verify.tl) against the network
// identity from genesis. Lines (captured over RPC):
//   I <identity>                      group key (G2), from genesis extraData
//   A <index> <fee recipient>         validator index (sorted keys) -> address
//   K <height> <view> <hash> <miner> <certificate hex>
//   T <height> <hash>                 eth_getBlockByNumber('finalized') then
// Checks, per K: the certificate decodes as an epoch-0 finalization of that
// view whose payload is the block hash; it BLS-verifies (argv[1] "all": every
// certificate; default "quick": the last three, the eth-finalized block among
// them, plus a copy with one flipped signature byte that must fail); the
// voter reports exactly that (view, digest) finalized, with the certificate
// bytes; and when the next K is the next view, the leader the voter elects
// for it from this certificate's seed (commonware elector::Random V1) is the
// validator whose fee recipient mined that block. At the end the T block
// must be the last K, finalized by the voter. Prints counts and "ok"; exits
// 1 on any mismatch.
// Build: rt.tl crypto/sha256.tl, the crypto/bls12381_*.tl files of
// consensus/verify.tl, consensus/simplex.tl consensus/codec.tl
// consensus/verify.tl consensus/devnet_fixtures.tl drivers/simplex_devnet.tl

// Checked: the fixture text and the parse targets are fixed-size globals
// read through guarded indices or mem_sl spans; a loop that would run past
// its old fuel, or a parse past a buffer, halts (mem_bad) where the old
// pointer code trapped or ran off its arena buffer.

const DV_BUFN = 1048576;
const DV_TMPN = 8192;
const DV_ADDRN = 320;      // 20 * 16
var dv_bufa: [u8; 1048576];
var dv_tmpa: [u8; 8192];
var dv_hash: [u8; 64];
var dv_miner: [u8; 64];
var dv_ident: [u8; 128];
var dv_gen: [u8; 32];
var dv_addr: [u8; 320];
var dv_fin_dig: [u8; 32];
var dv_last_hash: [u8; 32];
var dv_pos: u64;
var dv_line: u64;
var dv_fail: u64;
var dv_nval: u64;
var dv_all: u64;
var dv_nk: u64;
var dv_k: u64;
var dv_ver: u64;
var dv_fin: u64;
var dv_fin_view: u64;
var dv_fin_cert: u64;
var dv_matched: u64;
var dv_lead_ok: u64;
var dv_prev_view: u64;
var dv_last_h: u64;
var dv_last_ok: u64;
var dv_tamper: u64;
var dv_tip_ok: u64;

@span(return, DV_TMPN) fn dv_tmpp() -> u64 {
    return bufaddr(dv_tmpa);
}

@span(return, 64) fn dv_hashb() -> u64 {
    return bufaddr(dv_hash);
}

@span(return, 32) fn dv_hashp() -> u64 {
    return mem_sl(dv_hashb(), 64, 0, 32);
}

@span(return, 64) fn dv_minerb() -> u64 {
    return bufaddr(dv_miner);
}

@span(return, 128) fn dv_identb() -> u64 {
    return bufaddr(dv_ident);
}

@span(return, 96) fn dv_identp() -> u64 {
    return mem_sl(dv_identb(), 128, 0, 96);
}

@span(return, 32) fn dv_genp() -> u64 {
    return bufaddr(dv_gen);
}

@span(return, DV_ADDRN) fn dv_addrp() -> u64 {
    return bufaddr(dv_addr);
}

@span(return, 32) fn dv_fdp() -> u64 {
    return bufaddr(dv_fin_dig);
}

@span(return, 32) fn dv_lhp() -> u64 {
    return bufaddr(dv_last_hash);
}

// The certificate bytes (n) at the scratch's start.
@span(return, n) fn dv_certp(n: u64) -> u64 {
    return mem_sl(dv_tmpp(), DV_TMPN, 0, n);
}

// Fixture byte p (halts past the buffer).
fn dv_at(p: u64) -> u64 {
    if p >= DV_BUFN {
        mem_bad();
        return 0;
    }
    return dv_bufa[p];
}

fn dv_bad(code: u64) -> u64 {
    dv_fail = mem_inc(dv_fail);
    put('f'); put('a'); put('i'); put('l'); put(' ');
    put_num(dv_line); put(' '); put_num(code); put(10);
    return 0;
}

// The parse loops count their steps: one that would run past its old fuel
// halts (mem_bad), as running out of fuel did.
fn dv_sp() -> u64 {
    let k = 0;
    while k < 64 && dv_pos < dvf_len && dv_at(dv_pos) == ' ' fuel 64 {
        dv_pos = mem_inc(dv_pos);
        k = k + 1;
    }
    if k == 64 && dv_pos < dvf_len && dv_at(dv_pos) == ' ' {
        mem_bad();
    }
    return 0;
}

fn dv_num() -> u64 {
    dv_sp();
    let v = 0;
    let k = 0;
    while k < 24 && dv_pos < dvf_len fuel 24 {
        let c = dv_at(dv_pos);
        if c < '0' || c > '9' {
            return v;
        }
        v = wadd(wmul(v, 10), c - '0');
        dv_pos = mem_inc(dv_pos);
        k = k + 1;
    }
    if k == 24 && dv_pos < dvf_len {
        mem_bad();
    }
    return v;
}

fn dv_nib(c: u64) -> u64 {
    if c >= 'a' {
        return mem_add(c - 'a', 10);
    }
    return mem_sub(c, '0');
}

// Hex bytes at dv_pos into dst (dn bytes; halts past them); their count.
@span(dst, dn) fn dv_hex(dst: u64, dn: u64) -> u64 {
    dv_sp();
    let n = 0;
    while n < 4096 && mem_inc(dv_pos) < dvf_len fuel 4096 {
        let c = dv_at(dv_pos);
        if c == ' ' || c == 10 {
            return n;
        }
        if n >= dn {
            mem_bad();
            return n;
        }
        mem_st8(dst, dn, n, wadd(wmul(dv_nib(c), 16), dv_nib(dv_at(mem_inc(dv_pos)))) & 255);
        n = n + 1;
        dv_pos = mem_add(dv_pos, 2);
    }
    if n == 4096 && mem_inc(dv_pos) < dvf_len {
        mem_bad();
    }
    return n;
}

fn dv_eol() -> u64 {
    let k = 0;
    while k < 8192 && dv_pos < dvf_len && dv_at(dv_pos) != 10 fuel 8192 {
        dv_pos = mem_inc(dv_pos);
        k = k + 1;
    }
    if k == 8192 && dv_pos < dvf_len && dv_at(dv_pos) != 10 {
        mem_bad();
    }
    dv_pos = mem_inc(dv_pos);
    return 0;
}

// --- hooks (passive observer) --------------------------------------------------

fn node_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    return 0;
}

fn node_verify(parent: u64, digest: u64) -> u64 {
    return 1;
}

fn node_certify(digest: u64) -> u64 {
    return 1;
}

fn node_block(digest: u64, bytes: u64, len: u64) -> u64 {
    return 0;
}

@span(digest, 32, cert, certlen) fn node_finalized(digest: u64, epoch: u64, view: u64, cert: u64, certlen: u64) -> u64 {
    dv_fin = mem_inc(dv_fin);
    dv_fin_view = view;
    dv_fin_cert = certlen;
    sx_copy(dv_fdp(), digest, 32);
    return 0;
}

fn journal_persist(addr: u64, len: u64) -> u64 {
    return 0;
}

// --- checks --------------------------------------------------------------------

// Index of the validator whose fee recipient is the 20 bytes at a, or 99.
@span(a, 20) fn dv_index_of(a: u64) -> u64 {
    let i = 0;
    while i < dv_nval && i < 16 fuel 16 {
        if sx_eq(mem_sl(dv_addrp(), DV_ADDRN, 20 * i, 20), a, 20) == 1 {
            return i;
        }
        i = i + 1;
    }
    return 99;
}

fn dv_count_k() -> u64 {
    let p = 0;
    let n = 0;
    let bol = 1;
    while p < 1048576 && p < dvf_len fuel 1048576 {
        let c = dv_at(p);
        if bol == 1 && c == 'K' {
            n = mem_inc(n);
        }
        bol = 0;
        if c == 10 {
            bol = 1;
        }
        p = p + 1;
    }
    if p == 1048576 && p < dvf_len {
        mem_bad();
    }
    return n;
}

fn dv_line_k() -> u64 {
    let h = dv_num();
    let v = dv_num();
    dv_hex(dv_hashb(), 64);
    dv_hex(dv_minerb(), 64);
    let n = dv_hex(dv_tmpp(), DV_TMPN);
    dv_k = mem_inc(dv_k);
    // The previous certificate's seed elected this view's leader.
    if dv_prev_view != 0 && v == mem_inc(dv_prev_view) {
        sx_select(0);
        let l = sx_leader(v);
        if l == SX_NOLEADER || l != dv_index_of(mem_sl(dv_minerb(), 64, 0, 20)) {
            return dv_bad(1);
        }
        dv_lead_ok = mem_inc(dv_lead_ok);
    }
    if cw_decode_cert(dv_certp(n), n) != 1 || cw_kind != VoteKind.Finalize || cw_epoch != 0 || cw_view != v || sx_eq(cw_payload_s(), dv_hashp(), 32) != 1 {
        return dv_bad(2);
    }
    if dv_all == 1 || mem_add(dv_k, 3) > dv_nk {
        if cwv_cert(dv_identp()) != 1 {
            return dv_bad(3);
        }
        dv_ver = mem_inc(dv_ver);
        if dv_k == dv_nk {
            // One flipped seed-signature byte must fail.
            if n < 10 || n - 10 >= DV_TMPN {
                mem_bad();
                return 0;
            }
            let a = n - 10;
            dv_tmpa[a] = (dv_tmpa[a] ^ 1) & 255;
            if cw_decode_cert(dv_certp(n), n) == 1 && cwv_cert(dv_identp()) == 1 {
                return dv_bad(4);
            }
            dv_tmpa[a] = (dv_tmpa[a] ^ 1) & 255;
            dv_tamper = mem_inc(dv_tamper);
            cw_decode_cert(dv_certp(n), n);
        }
    }
    let f0 = dv_fin;
    sx_select(0);
    sx_on_cert(dv_k, cw_kind, cw_epoch, cw_view, cw_parent, cw_payload_s(), dv_certp(n), n);
    if dv_fin != mem_inc(f0) || dv_fin_view != v || dv_fin_cert != n || sx_eq(dv_fdp(), dv_hashp(), 32) != 1 {
        return dv_bad(5);
    }
    dv_matched = mem_inc(dv_matched);
    dv_prev_view = v;
    dv_last_h = h;
    dv_last_ok = 1;
    sx_copy(dv_lhp(), dv_hashp(), 32);
    return 0;
}

fn dv_line_t() -> u64 {
    let h = dv_num();
    dv_hex(dv_hashb(), 64);
    if dv_last_ok != 1 || h != dv_last_h || sx_eq(dv_hashp(), dv_lhp(), 32) != 1 {
        return dv_bad(6);
    }
    dv_tip_ok = 1;
    return 0;
}

fn dv_kv(a: u64, b: u64, v: u64) -> u64 {
    put(' '); put(a); put(b); put('='); put_num(v);
    return 0;
}

var dv_tempo: [u8; 5] = "TEMPO";

@span(return, 5) fn dv_nsp() -> u64 {
    return bufaddr(dv_tempo);
}

fn main() -> u64 {
    dvf_load(bufaddr(dv_bufa), DV_BUFN);
    if argc() > 1 {
        let s = sys_argv(1);
        if sys_n > 0 && mem_ld8(s, 4097, 0) == 'a' {
            dv_all = 1;
        }
    }
    cw_init();
    cwv_init(dv_nsp(), 5);
    sxv_init(0, 5, 5, 1, 0, 0, 1000000, dv_genp());
    sx_elector(0, SxElect.V1);
    dv_nk = dv_count_k();
    let ln = 0;
    while ln < 1048576 && dv_pos < dvf_len fuel 1048576 {
        ln = ln + 1;
        dv_line = mem_inc(dv_line);
        let op = dv_at(dv_pos);
        dv_pos = mem_inc(dv_pos);
        if op == 'I' {
            dv_hex(dv_identb(), 128);
        } else if op == 'A' {
            let k = dv_num();
            if k < 16 {
                let o = 20 * k;
                if o > DV_ADDRN {
                    mem_bad();
                    o = DV_ADDRN;
                }
                let room = DV_ADDRN - o;
                let d = mem_sl(dv_addrp(), DV_ADDRN, o, room);
                dv_hex(d, room);
                if k + 1 > dv_nval {
                    dv_nval = k + 1;
                }
            }
        } else if op == 'K' {
            dv_line_k();
        } else if op == 'T' {
            dv_line_t();
        }
        dv_eol();
    }
    if ln == 1048576 && dv_pos < dvf_len {
        mem_bad();
    }
    put('d'); put('e'); put('v'); put('n'); put('e'); put('t');
    dv_kv('k', 's', dv_k);
    dv_kv('f', 'n', dv_matched);
    dv_kv('v', 'f', dv_ver);
    dv_kv('t', 'p', dv_tamper);
    dv_kv('l', 'd', dv_lead_ok);
    dv_kv('t', 'i', dv_tip_ok);
    if dv_fail == 0 {
        put(' '); put('o'); put('k');
    }
    put(10);
    flush();
    if dv_fail != 0 || dv_matched != dv_nk || dv_tip_ok != 1 || dv_tamper != 1 || dv_lead_ok == 0 {
        return 1;
    }
    return 0;
}
