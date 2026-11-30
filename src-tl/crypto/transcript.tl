// commonware-cryptography's Transcript (cryptography/src/transcript.rs at
// commonwarexyz/monorepo v2026.10.0), byte for byte, in tl0 over
// crypto/blake3.tl. commonware-stream's SAKE handshake and CUPS record
// layer derive their confirmations and cipher keys from it.
//
// Semantics (Rust -> here):
//   start(tag, summary?): BLAKE3 hasher, keyed by the 32-byte summary when
//     given, plain otherwise; then one byte tag: New 0, Resume 1, Fork 2,
//     Noise 3; pending = 0.
//   append(data): hasher.update(data); pending += len (a u64; overflow
//     traps here, panics there).
//   flush: hasher.update(F(pending)); pending = 0. F is the LEB128 varint
//     of pending (7 bits a byte, low first, high bit = more): V0 as is,
//     V1 byte-reversed.
//   commit(data) = append(data) then flush (so commit(empty) hashes F(0)
//     = 00, and append runs join one packet).
//   new(ns, v) = start(New, none) then commit(ns).
//   resume(s, v) = start(Resume, s).
//   summarize() = BLAKE3 finalize (32 bytes) of the hasher, after a flush
//     of a copy when pending != 0; the transcript itself is unchanged.
//   fork(label) = start(Fork, summarize()) then commit(label), same version.
//   noise(label) = start(Noise, summarize()) then commit(label); the RNG is
//     the XOF stream of that hasher read in order (fill_bytes, next_u32 and
//     next_u64 take consecutive bytes, little-endian for the integers;
//     chunking does not matter).
//
// Build: crypto/blake3.tl crypto/transcript.tl YOURS.tl.
// API: a transcript lives in TR_BYTES bytes of arena at t (the caller's
// slot: arena_alloc(TR_BYTES)); addresses, lengths and versions public,
// data, summaries and noise secret.
//   tr_new(t, ns, n, ver)            Transcript::new(ns, V0 (0) / V1 (1))
//   tr_resume(t, sum, ver)           Transcript::resume(summary at sum)
//   tr_append(t, data, n)            append
//   tr_commit(t, data, n)            commit
//   tr_summarize(t, out)             out[0..32] = summarize()
//   tr_fork(t, label, n, dst)        dst = fork(label) (dst may equal t)
//   tr_noise(t, label, n, out, outn) out[0..outn] = noise(label)'s first bytes
//   tr_noise_seek(t, label, n, seek, out, outn)  bytes seek..seek+outn
//   tr_version(t)                    0 or 1
// Each call loads the slot into blake3.tl's hasher globals and saves it back
// (ct_b3_load / ct_b3_save), so it clobbers any b3_ streaming in progress.

const TR_V0 = 0;
const TR_V1 = 1;
// ct-public
const TR_PEND = 4136;
// ct-public
const TR_VER = 4144;
const TR_BYTES = 4152;

var tr_sum: [u8; 32];
var tr_vb: [u8; 16];
var tr_tag: [u8; 8];
var tr_nz: [u8; 4152];

// tr_vb[0..k] = the length framing of v (LEB128, reversed for V1); returns k.
// A u64 takes at most 10 bytes, so k < 9 never stops the loop first.
fn tr_lenframe(v: u64, ver: u64) -> u64 {
    let k = 0;
    let x = v;
    while x >= 128 && k < 9 fuel 10 {
        tr_vb[k] = (x & 127) | 128;
        x = x >> 7;
        k = k + 1;
    }
    tr_vb[k] = x & 127;
    k = k + 1;
    if ver == TR_V1 {
        // swap i and k - 1 - i for i < k / 2 (k <= 10, so (k + 15 - i) % 16
        // is k - 1 - i there)
        let i = 0;
        while i < 5 fuel 5 {
            if i + i + 1 < k {
                let j = (k + 15 - i) % 16;
                let c = tr_vb[i];
                tr_vb[i] = tr_vb[j];
                tr_vb[j] = c;
            }
            i = i + 1;
        }
    }
    return k;
}

@span(t, TR_BYTES)
fn tr_version(t: u64) -> u64 {
    return load64(t + TR_VER);
}

// keyed != 0: the hasher is keyed by the 32 bytes at sum.
@span(t, TR_BYTES, sum, 32)
@pre(tag <= 3)
fn tr_start(t: u64, tag: u64, keyed: u64, sum: u64, ver: u64) -> u64 {
    if keyed != 0 {
        b3_init_keyed(sum);
    } else {
        b3_init();
    }
    tr_tag[0] = tag;
    b3_update(tr_tag, 1);
    ct_b3_save(t);
    store64(t + TR_PEND, 0);
    store64(t + TR_VER, ver);
    return 0;
}

// pend + n for a span length n (at most 2^47): halts once pend passes
// 2^64 - 1 - 2^47, where Rust's u64 addition could panic (a transcript
// never gets near: that is 2^64 - 2^47 bytes appended).
@halts("unreviewed") @pre(b <= 140737488355328) fn tr_add(a: u64, b: u64) -> u64 {
    if a > 18446603336221196287 {
        rt_fatal(70);
    }
    return a + b;
}

@span(t, TR_BYTES, data, n)
fn tr_append(t: u64, data: u64, n: u64) -> u64 {
    let pend = tr_add(load64(t + TR_PEND), n);
    ct_b3_load(t);
    b3_update(data, n);
    ct_b3_save(t);
    store64(t + TR_PEND, pend);
    return 0;
}

@span(t, TR_BYTES, data, n)
fn tr_commit(t: u64, data: u64, n: u64) -> u64 {
    let pend = tr_add(load64(t + TR_PEND), n);
    ct_b3_load(t);
    b3_update(data, n);
    let k = tr_lenframe(pend, tr_version(t));
    b3_update(tr_vb, k);
    ct_b3_save(t);
    store64(t + TR_PEND, 0);
    return 0;
}

@span(t, TR_BYTES, ns, n)
fn tr_new(t: u64, ns: u64, n: u64, ver: u64) -> u64 {
    tr_start(t, 0, 0, tr_sum, ver);
    return tr_commit(t, ns, n);
}

@span(t, TR_BYTES, sum, 32)
fn tr_resume(t: u64, sum: u64, ver: u64) -> u64 {
    return tr_start(t, 1, 1, sum, ver);
}

// The slot is left as it was (a pending packet is framed on a copy).
@span(t, TR_BYTES, out, 32)
fn tr_summarize(t: u64, out: u64) -> u64 {
    ct_b3_load(t);
    let pend = load64(t + TR_PEND);
    if pend != 0 {
        let k = tr_lenframe(pend, tr_version(t));
        b3_update(tr_vb, k);
    }
    return b3_finalize(out, 32);
}

@span(t, TR_BYTES, label, n, dst, TR_BYTES)
fn tr_fork(t: u64, label: u64, n: u64, dst: u64) -> u64 {
    let ver = tr_version(t);
    tr_summarize(t, tr_sum);
    tr_start(dst, 2, 1, tr_sum, ver);
    return tr_commit(dst, label, n);
}

@span(t, TR_BYTES, label, n, out, outn)
fn tr_noise_seek(t: u64, label: u64, n: u64, seek: u64, out: u64, outn: u64) -> u64 {
    let ver = tr_version(t);
    tr_summarize(t, tr_sum);
    tr_start(tr_nz, 3, 1, tr_sum, ver);
    tr_commit(tr_nz, label, n);
    ct_b3_load(tr_nz);
    return b3_finalize_seek(out, outn, seek);
}

@span(t, TR_BYTES, label, n, out, outn)
fn tr_noise(t: u64, label: u64, n: u64, out: u64, outn: u64) -> u64 {
    return tr_noise_seek(t, label, n, 0, out, outn);
}
