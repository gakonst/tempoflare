// Test driver for src-tl/crypto/transcript.tl, linked by
// tests/crypto_transcript.tl with drivers/vecfile.tl. Runs a script on
// stdin, one op per line on the current transcript, hex fields ("-"
// empty); '#' lines are comments:
//   N VER NS          t = Transcript::new(NS, V0 (0) / V1 (1))
//   R                 t = Transcript::resume(t.summarize(), version)
//   a DATA / c DATA   t.append / t.commit
//   f LABEL           t = t.fork(LABEL)
//   s SUM             expect t.summarize() == SUM
//   F LABEL SUM       expect t.fork(LABEL).summarize() == SUM
//   n LABEL SEEK OUT  expect t.noise(LABEL) bytes SEEK..SEEK+len(OUT) == OUT
//                     (also read as one stream from 0 and compared; SEEK
//                     and len(OUT) at most TD_OCAP)
// Prints MISMATCH lines and "transcript: ok / total vectors"; exit 1 unless
// all pass.

const TD_OCAP = 65536;
const TD_WCAP = 131072;

var td_m_sum: [u8; 16] = "transcript";
var td_t: [u8; TR_BYTES];
var td_u: [u8; TR_BYTES];
var td_s: [u8; 32];
var td_o: [u8; TD_OCAP];
var td_w: [u8; TD_WCAP];

fn td_vec() -> u64 {
    let t = bufaddr(td_t);
    let s = bufaddr(td_s);
    let c = vf_op();
    if c == 'N' {
        let nn = vf_blen(2);
        let ns = vf_get(2, nn);
        tr_new(t, ns, nn, vf_num(1));
        return 0;
    }
    if c == 'R' {
        tr_summarize(t, s);
        return tr_resume(t, s, tr_version(t));
    }
    let n1 = vf_blen(1);
    let d1 = vf_get(1, n1);
    if c == 'a' {
        return tr_append(t, d1, n1);
    }
    if c == 'c' {
        return tr_commit(t, d1, n1);
    }
    if c == 'f' {
        return tr_fork(t, d1, n1, t);
    }
    if c == 's' {
        tr_summarize(t, s);
        return vf_check(vf_eq(s, 32, 1), s, 32);
    }
    if c == 'F' {
        let u = bufaddr(td_u);
        tr_fork(t, d1, n1, u);
        tr_summarize(u, s);
        return vf_check(vf_eq(s, 32, 2), s, 32);
    }
    if c == 'n' {
        let seek = vf_num(2);
        let outn = vf_blen(3);
        if seek > TD_OCAP || outn > TD_OCAP {
            exit(5);
        }
        let o = bufaddr(td_o);
        tr_noise_seek(t, d1, n1, seek, o, outn);
        tr_noise(t, d1, n1, bufaddr(td_w), seek + outn);
        let same = 1;
        let i = 0;
        while i < outn fuel TD_OCAP {
            if td_w[seek + i] != td_o[i] {
                same = 0;
            }
            i = i + 1;
        }
        return vf_check(same & vf_eq(o, outn, 3), o, outn);
    }
    exit(5);
    return 0;
}

fn transcript_drv_main() -> u64 {
    read_all();
    let it = 0;
    while it < MAX_SRC && vf_next() == 1 fuel MAX_SRC {
        it = it + 1;
        td_vec();
    }
    return vf_done(bufaddr(td_m_sum), 16);
}
