// Golden test of Tempo's Simplex leader election (consensus/simplex.tl:
// sx_leader, sx_elect_seed, sx_on_cert's seed) against commonware-consensus
// 2026.10.0 elector::Random<Sha256>, V0 and V1, as Tempo builds it
// (crates/consensus/src/epoch/manager/actor.rs). Fixtures:
// consensus/cw_elect_fixtures.tl, the output of
// a commonware program not kept in the tree (bls12381_threshold::vrf over MinSig,
// namespace TEMPO, n = 4, commonware_utils::test_rng). Lines:
//   G e n l0 l1                  view 1's leader of epoch e (no seed)
//   E e v l0 l1 cert             view v's nullification and the leader of
//                                v + 1 commonware elects from it (n = 4)
//   S n l0 l1 seed               select_leader(n, seed) for other n
//   Z e v p l0 l1 payload cert   a finalization certificate
// Checks: the elected leaders, byte for byte from the certificate's seed;
// for views below SX_W, active voters in V0 and V1 mode fed the
// certificates in order enter v + 1 with that leader, and propose in v + 1
// exactly when they lead it (never before the seed is known); a
// finalization certificate reaches node_finalized intact (epoch, view,
// bytes); node_propose sees the hook context (view, the voter as leader)
// and its key through sx_participant_pk. Prints counts and "ok"; exits 1 on
// any mismatch.
// Build: rt.tl crypto/sha256.tl consensus/simplex.tl consensus/codec.tl
// consensus/cw_elect_fixtures.tl drivers/simplex_elect.tl


// Checked: the fixture text, the hex scratch, the participant table and the
// hooks' buffers are fixed-size globals read through guarded indices or
// mem_sl spans; a parse step past them halts (mem_bad), where the old
// pointer code ran off its arena buffer.

const CE_BUFN = 1048576;   // fixture text
const CE_TMPN = 8192;      // hex scratch: a certificate at 0, a payload at 2048
const CE_PAY = 2048;
const CE_FCN = 512;        // a finalization certificate kept by the hook

var ce_bufa: [u8; 1048576];
var ce_tmpa: [u8; 8192];
var ce_gen: [u8; 32];
var ce_fin_cert: [u8; 512];
var ce_fin_dig: [u8; 32];
var ce_pk: [u8; 32];
var ce_pks: [u8; 128];
var ce_zero: [u8; 32];
var ce_pos: u64;
var ce_line: u64;
var ce_fail: u64;
var ce_n_g: u64;
var ce_n_e: u64;
var ce_n_s: u64;
var ce_n_z: u64;
var ce_n_run: u64;
var ce_n_prop: u64;
var ce_epoch: [u64; 4];
var ce_fin_n: u64;
var ce_fin_epoch: u64;
var ce_fin_view: u64;
var ce_fin_len: u64;
var ce_n_hook: u64;

@span(return, CE_TMPN) fn ce_tmpp() -> u64 {
    return bufaddr(ce_tmpa);
}

@span(return, 32) fn ce_genp() -> u64 {
    return bufaddr(ce_gen);
}

@span(return, CE_FCN) fn ce_fcp() -> u64 {
    return bufaddr(ce_fin_cert);
}

@span(return, 32) fn ce_fdp() -> u64 {
    return bufaddr(ce_fin_dig);
}

@span(return, 32) fn ce_pkp() -> u64 {
    return bufaddr(ce_pk);
}

@span(return, 128) fn ce_pksp() -> u64 {
    return bufaddr(ce_pks);
}

@span(return, 32) fn ce_zerop() -> u64 {
    return bufaddr(ce_zero);
}

// The certificate bytes (n) at the scratch's start, the payload after them.
@span(return, n) fn ce_certp(n: u64) -> u64 {
    return mem_sl(ce_tmpp(), CE_TMPN, 0, n);
}

@span(return, 32) fn ce_payp() -> u64 {
    return mem_sl(ce_tmpp(), CE_TMPN, CE_PAY, 32);
}

// Fixture byte p (halts past the buffer).
fn ce_at(p: u64) -> u64 {
    if p >= CE_BUFN {
        mem_bad();
        return 0;
    }
    return ce_bufa[p];
}

fn ce_bad(code: u64) -> u64 {
    ce_fail = mem_inc(ce_fail);
    put('f'); put('a'); put('i'); put('l'); put(' ');
    put_num(ce_line); put(' '); put_num(code); put(10);
    return 0;
}

// The parse loops count their steps: one that would run past its old fuel
// halts (mem_bad), as running out of fuel did.
fn ce_sp() -> u64 {
    let k = 0;
    while k < 64 && ce_pos < cwe_len && ce_at(ce_pos) == ' ' fuel 64 {
        ce_pos = mem_inc(ce_pos);
        k = k + 1;
    }
    if k == 64 && ce_pos < cwe_len && ce_at(ce_pos) == ' ' {
        mem_bad();
    }
    return 0;
}

fn ce_num() -> u64 {
    ce_sp();
    let v = 0;
    let k = 0;
    while k < 24 && ce_pos < cwe_len fuel 24 {
        let c = ce_at(ce_pos);
        if c < '0' || c > '9' {
            return v;
        }
        v = wadd(wmul(v, 10), c - '0');
        ce_pos = mem_inc(ce_pos);
        k = k + 1;
    }
    if k == 24 && ce_pos < cwe_len {
        mem_bad();
    }
    return v;
}

fn ce_nib(c: u64) -> u64 {
    if c >= 'a' {
        return mem_add(c - 'a', 10);
    }
    return mem_sub(c, '0');
}

// Hex bytes at ce_pos into the scratch from offset off; returns their count.
fn ce_hex(off: u64) -> u64 {
    ce_sp();
    let n = 0;
    while n < 4096 && mem_inc(ce_pos) < cwe_len fuel 4096 {
        let c = ce_at(ce_pos);
        if c == ' ' || c == 10 {
            return n;
        }
        let k = mem_add(off, n);
        if k >= CE_TMPN {
            mem_bad();
            return n;
        }
        ce_tmpa[k] = wadd(wmul(ce_nib(c), 16), ce_nib(ce_at(mem_inc(ce_pos)))) & 255;
        n = n + 1;
        ce_pos = mem_add(ce_pos, 2);
    }
    if n == 4096 && mem_inc(ce_pos) < cwe_len {
        mem_bad();
    }
    return n;
}

fn ce_eol() -> u64 {
    let k = 0;
    while k < 8192 && ce_pos < cwe_len && ce_at(ce_pos) != 10 fuel 8192 {
        ce_pos = mem_inc(ce_pos);
        k = k + 1;
    }
    if k == 8192 && ce_pos < cwe_len && ce_at(ce_pos) != 10 {
        mem_bad();
    }
    ce_pos = mem_inc(ce_pos);
    return 0;
}

// --- hooks ---------------------------------------------------------------------

@span(parent, 32, out, 32) fn node_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    // Hook context: this view, the voter as leader, its key from the table.
    ce_n_hook = mem_inc(ce_n_hook);
    if sx_hook_view != view || sx_hook_leader != 0 || sx_hook_epoch != sx_epoch[sx_inst] || sx_participant_pk(sx_hook_leader, ce_pkp()) != 1 || ce_pk[0] != 1 || ce_pk[31] != 1 {
        ce_bad(60);
    }
    let i = 0;
    while i < 32 fuel 32 {
        mem_st8(out, 32, i, 0);
        i = i + 1;
    }
    mem_put_le64(mem_sl(out, 32, 0, 8), view);
    mem_st8(out, 32, 31, 0xe1);
    return 1;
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
    ce_fin_n = mem_inc(ce_fin_n);
    ce_fin_epoch = epoch;
    ce_fin_view = view;
    ce_fin_len = certlen;
    sx_copy(ce_fdp(), digest, 32);
    if cert != 0 && certlen <= CE_FCN {
        sx_copy(mem_sl(ce_fcp(), CE_FCN, 0, certlen), cert, certlen);
    }
    return 0;
}

fn journal_persist(addr: u64, len: u64) -> u64 {
    return 0;
}

// --- checks --------------------------------------------------------------------

// Voter instance i (1: V0, 2: V1), active, me = 0 of n = 4, at epoch e.
@pre(i < 4) fn ce_voter(i: u64, e: u64, mode: SxElect) -> u64 {
    sxv_init(i, 4, 0, 0, e, 0, 1000, ce_genp());
    sx_elector(i, mode);
    sx_participants(i, ce_pksp(), 4 * 32);
    ce_epoch[i] = e;
    return 0;
}

// Own notarize votes for view w in the last handler's outbound queue.
fn ce_props(w: u64) -> u64 {
    let c = 0;
    let o = 0;
    while o < sx_ob_n fuel SX_OBMAX {
        if sx_ob_kind[o] == VoteKind.Notarize && sx_ob_view[o] == w && sx_ob_re[o] == 0 {
            c = mem_inc(c);
        }
        o = o + 1;
    }
    return c;
}

// Feed view v's certificate (the scratch's first len bytes) to voter i and
// check it enters v + 1 led by l, proposing there exactly when it leads it.
@span(dig, 32) @pre(i < SX_NI) fn ce_run(i: u64, kind: VoteKind, e: u64, v: u64, parent: u64, dig: u64, len: u64, l: u64) -> u64 {
    sx_select(i);
    let v1 = mem_inc(v);
    if sx_leader(v1) != SX_NOLEADER {
        return ce_bad(20 + i);
    }
    sx_on_cert(ce_line, kind, e, v, parent, dig, ce_certp(len), len);
    if sx_leader(v1) != l {
        return ce_bad(30 + i);
    }
    if kind == VoteKind.Nullify && sx_view[i] != v1 {
        return ce_bad(40 + i);
    }
    let want = 0;
    if l == 0 {
        want = 1;
    }
    if ce_props(v1) != want {
        return ce_bad(50 + i);
    }
    ce_n_prop = mem_add(ce_n_prop, want);
    ce_n_run = mem_inc(ce_n_run);
    return 0;
}

fn ce_line_g() -> u64 {
    let e = ce_num();
    let n = ce_num();
    let l0 = ce_num();
    let l1 = ce_num();
    sxv_init(0, n, 0, 1, e, 0, 1000, ce_genp());
    sx_elector(0, SxElect.V0);
    sx_select(0);
    if sx_leader(1) != l0 {
        return ce_bad(1);
    }
    sx_elector(0, SxElect.V1);
    if sx_leader(1) != l1 {
        return ce_bad(2);
    }
    ce_n_g = mem_inc(ce_n_g);
    return 0;
}

fn ce_line_e() -> u64 {
    let e = ce_num();
    let v = ce_num();
    let l0 = ce_num();
    let l1 = ce_num();
    let n = ce_hex(0);
    if cw_decode_cert(ce_certp(n), n) != 1 || cw_kind != VoteKind.Nullify || cw_epoch != e || cw_view != v {
        return ce_bad(3);
    }
    if sx_elect_seed(SxElect.V0, cw_ssig_s(), 4) != l0 || sx_elect_seed(SxElect.V1, cw_ssig_s(), 4) != l1 {
        return ce_bad(4);
    }
    ce_n_e = mem_inc(ce_n_e);
    if mem_add(v, 2) < SX_W {
        if v == 1 || ce_epoch[1] != e {
            ce_voter(1, e, SxElect.V0);
            ce_voter(2, e, SxElect.V1);
        }
        // A nullification names no digest: the voter is handed zeros.
        ce_run(1, VoteKind.Nullify, e, v, 0, ce_zerop(), n, l0);
        ce_run(2, VoteKind.Nullify, e, v, 0, ce_zerop(), n, l1);
    }
    return 0;
}

fn ce_line_s() -> u64 {
    let n = ce_num();
    let l0 = ce_num();
    let l1 = ce_num();
    if ce_hex(0) != SX_SEEDLEN {
        return ce_bad(5);
    }
    if n == 0 {
        mem_bad();
        return 0;
    }
    let seed = ce_certp(SX_SEEDLEN);
    if sx_elect_seed(SxElect.V0, seed, n) != l0 || sx_elect_seed(SxElect.V1, seed, n) != l1 {
        return ce_bad(6);
    }
    ce_n_s = mem_inc(ce_n_s);
    return 0;
}

fn ce_line_z() -> u64 {
    let e = ce_num();
    let v = ce_num();
    let p = ce_num();
    let l0 = ce_num();
    let l1 = ce_num();
    ce_hex(CE_PAY);
    let pay = ce_payp();
    let n = ce_hex(0);
    if cw_decode_cert(ce_certp(n), n) != 1 || cw_kind != VoteKind.Finalize || cw_view != v || cw_parent != p || sx_eq(cw_payload_s(), pay, 32) != 1 {
        return ce_bad(7);
    }
    ce_voter(3, e, SxElect.V1);
    ce_fin_n = 0;
    ce_run(3, VoteKind.Finalize, e, v, p, pay, n, l1);
    if ce_fin_n != 1 || ce_fin_epoch != e || ce_fin_view != v || ce_fin_len != n || n > CE_FCN {
        return ce_bad(8);
    }
    if sx_eq(mem_sl(ce_fcp(), CE_FCN, 0, n), ce_certp(n), n) != 1 || sx_eq(ce_fdp(), pay, 32) != 1 {
        return ce_bad(8);
    }
    // Finalized by votes: node_finalized gets cert = 0 (the node fetches it).
    ce_voter(3, e, SxElect.V1);
    sx_select(3);
    ce_fin_n = 0;
    sx_on_vote(1, VoteKind.Finalize, 1, e, v, p, pay);
    sx_on_vote(2, VoteKind.Finalize, 2, e, v, p, pay);
    sx_on_vote(3, VoteKind.Finalize, 3, e, v, p, pay);
    if ce_fin_n != 1 || ce_fin_len != 0 || ce_fin_view != v {
        return ce_bad(9);
    }
    if sx_elect_seed(SxElect.V0, cw_ssig_s(), 4) != l0 {
        return ce_bad(10);
    }
    ce_n_z = mem_inc(ce_n_z);
    return 0;
}

fn ce_kv(a: u64, b: u64, v: u64) -> u64 {
    put(' '); put(a); put(b); put('='); put_num(v);
    return 0;
}

fn main() -> u64 {
    // Participant table: key j is 32 bytes of j + 1.
    let j = 0;
    while j < 128 fuel 128 {
        ce_pks[j] = j / 32 + 1;
        j = j + 1;
    }
    cwe_load(bufaddr(ce_bufa), CE_BUFN);
    cw_init();
    sxv_init(0, 4, 0, 1, 0, 0, 1000, ce_genp());
    ce_epoch[1] = 18446744073709551615;
    let ln = 0;
    while ln < 1048576 && ce_pos < cwe_len fuel 1048576 {
        ln = ln + 1;
        ce_line = mem_inc(ce_line);
        let op = ce_at(ce_pos);
        ce_pos = mem_inc(ce_pos);
        if op == 'G' {
            ce_line_g();
        } else if op == 'E' {
            ce_line_e();
        } else if op == 'S' {
            ce_line_s();
        } else if op == 'Z' {
            ce_line_z();
        }
        ce_eol();
    }
    if ln == 1048576 && ce_pos < cwe_len {
        mem_bad();
    }
    put('e'); put('l'); put('e'); put('c'); put('t');
    ce_kv('g', '1', ce_n_g);
    ce_kv('e', 'c', ce_n_e);
    ce_kv('s', 'n', ce_n_s);
    ce_kv('f', 'z', ce_n_z);
    ce_kv('r', 'n', ce_n_run);
    ce_kv('p', 'r', ce_n_prop);
    ce_kv('h', 'k', ce_n_hook);
    sx_select(1);
    if sx_participant_pk(4, ce_pkp()) != 0 || sx_participant_pk(3, ce_pkp()) != 1 || ce_pk[0] != 4 {
        ce_bad(61);
    }
    if ce_fail == 0 {
        put(' '); put('o'); put('k');
    }
    put(10);
    flush();
    if ce_fail != 0 || ce_n_e == 0 || ce_n_z == 0 {
        return 1;
    }
    return 0;
}
