// cf/snap_import.tl: a TLSNAP02 snapshot (node/snap.tl's format,
// docs/STORAGE.md) into the cf store, pushed in chunks of any size
// (cfi_feed): on Cloudflare the bytes arrive from R2 as BLOB events, on
// x86 from a file (cf/snap_cf.tl's U line, drivers/cf_replica.tl). Prefix
// cfi_. Every record goes through the store's write path (cs_set_account,
// cs_set_cc, cs_sstore, cs_set_code) in blocks of at most half the store's
// pinned limits, each committed (its root a partial one); the last commit's
// root must be the header's.
//
// The format, little-endian u64 words: a header of CFI_HDR bytes (magic
// "TLSNAP02", chain, number, ..., accounts @80, slots @88, codes @96,
// block hash @264, state root @296), then per account: address (32,
// zero padded), nonce, balance (32), code hash (32), TIP-1108 commitment
// (32), slot count, then its slots (slot 32, value 32); then per code:
// hash (32), length, bytes padded to 8; then "TLSNAPEN" and the bytes
// before it.

@deterministic;
@trusted("a push parser over its own staging buffer: every record is copied whole into cfi_stg (CFI_STG bytes, a longer record is refused) before it is read");

const CFI_HDR = 1096;
const CFI_ACC = 144;
const CFI_STG = 1048640;          // the largest record: a code of CS_CBIG bytes and its 40-byte head, padded
const CFI_E_MAGIC = 1;
const CFI_E_BIG = 2;
const CFI_E_ROOT = 3;
const CFI_E_TRAIL = 4;
const CFI_E_CODE = 5;

var cfi_hdr: [u8; CFI_HDR];
var cfi_stg: [u8; CFI_STG];
var cfi_sn: u64;                  // bytes staged
var cfi_need: u64;                // bytes the record being staged needs
var cfi_state: u64;               // 0 header, 1 account, 2 slot, 3 code head, 4 code bytes, 5 trailer, 6 done
var cfi_left_a: u64;              // accounts left
var cfi_left_s: u64;              // slots left of the account
var cfi_left_c: u64;              // codes left
var cfi_addr: [u8; 32];
var cfi_ch: [u8; 32];
var cfi_err: u64;
var cfi_bytes: u64;
var cfi_na: u64;
var cfi_ns: u64;
var cfi_nc: u64;
var cfi_chunks: u64;
var cfi_num: u64;
var cfi_clen: u64;

fn cfi_begin() -> u64 {
    cs_init();
    cfi_sn = 0;
    cfi_need = CFI_HDR;
    cfi_state = 0;
    cfi_err = 0;
    cfi_bytes = 0;
    cfi_na = 0;
    cfi_ns = 0;
    cfi_nc = 0;
    cfi_chunks = 0;
    return 0;
}

// a chunk committed when the open block nears the pinned limits
fn cfi_room() -> u64 {
    if cs_dan > CS_DA / 2 || cs_dsn > CS_DS / 2 {
        cs_commit();
        cfi_chunks = cfi_chunks + 1;
        cs_begin(cfi_num);
    }
    return 0;
}

fn cfi_magic(p: u64, last: u64) -> u64 {
    // "TLSNAP02" / "TLSNAPEN"
    if load8(p) != 'T' || load8(p + 1) != 'L' || load8(p + 2) != 'S' || load8(p + 3) != 'N' || load8(p + 4) != 'A' || load8(p + 5) != 'P' {
        return 0;
    }
    if last == 0 {
        return load8(p + 6) == '0' && load8(p + 7) == '2';
    }
    return load8(p + 6) == 'E' && load8(p + 7) == 'N';
}

// The record staged (cfi_need bytes at cfi_stg): applied; the next one's size set.
fn cfi_record() -> u64 {
    let p = bufaddr(cfi_stg);
    if cfi_state == 0 {
        cs_cpy(bufaddr(cfi_hdr), p, CFI_HDR);
        if cfi_magic(p, 0) == 0 {
            cfi_err = CFI_E_MAGIC;
            return 1;
        }
        cfi_num = load64(p + 16);
        cfi_left_a = load64(p + 80);
        cfi_left_c = load64(p + 96);
        cs_begin(cfi_num);
        cfi_state = 1;
        cfi_need = CFI_ACC;
    } else if cfi_state == 1 {
        cfi_room();
        cs_cpy(bufaddr(cfi_addr), p, 32);
        cs_set_account(p, load64(p + 32), p + 40, p + 72);
        if cs_z32(p + 104) == 0 {
            cs_set_cc(p, p + 104);
        }
        cfi_left_s = load64(p + 136);
        cfi_na = cfi_na + 1;
        cfi_left_a = cfi_left_a - 1;
        cfi_state = 2;
        cfi_need = 64;
    } else if cfi_state == 2 {
        cfi_room();
        cs_sstore(bufaddr(cfi_addr), p, p + 32);
        cfi_ns = cfi_ns + 1;
        cfi_left_s = cfi_left_s - 1;
        cfi_need = 64;
    } else if cfi_state == 3 {
        cs_cp32(bufaddr(cfi_ch), p);
        cfi_clen = load64(p + 32);
        if cfi_clen > CS_CBIG {
            cfi_err = CFI_E_BIG;
            return 1;
        }
        cfi_state = 4;
        cfi_need = (cfi_clen + 7) / 8 * 8;
    } else if cfi_state == 4 {
        let h = bufaddr(cfi_hdr) + 1056;      // scratch past the fields read
        st_keccak256(p, cfi_clen, h);
        if cs_eq32(h, bufaddr(cfi_ch)) == 0 {
            cfi_err = CFI_E_CODE;
            return 1;
        }
        cs_put_code(p, cfi_clen, h);
        cfi_nc = cfi_nc + 1;
        cfi_left_c = cfi_left_c - 1;
        cfi_state = 3;
        cfi_need = 40;
    } else if cfi_state == 5 {
        if cfi_magic(p, 1) == 0 || load64(p + 8) != cfi_bytes - 16 {
            cfi_err = CFI_E_TRAIL;
            return 1;
        }
        cfi_state = 6;
        cfi_need = 0;
        return 0;
    }
    // what comes next
    if cfi_state == 2 && cfi_left_s == 0 {
        cfi_state = 1;
        cfi_need = CFI_ACC;
    }
    if cfi_state == 1 && cfi_left_a == 0 {
        cfi_state = 3;
        cfi_need = 40;
    }
    if cfi_state == 3 && cfi_left_c == 0 {
        cfi_state = 5;
        cfi_need = 16;
    }
    return 0;
}

// n more bytes of the snapshot at p: 0, or 1 on a bad snapshot (cfi_err).
fn cfi_feed(p: u64, n: u64) -> u64 {
    let o = 0;
    while o < n && cfi_err == 0 fuel 4294967296 {
        if cfi_state == 6 {
            cfi_err = CFI_E_TRAIL;          // bytes past the trailer
            return 1;
        }
        if cfi_need > CFI_STG {
            cfi_err = CFI_E_BIG;
            return 1;
        }
        let k = cfi_need - cfi_sn;
        if k > n - o {
            k = n - o;
        }
        cs_cpy(bufaddr(cfi_stg) + cfi_sn, p + o, k);
        cfi_sn = cfi_sn + k;
        o = o + k;
        cfi_bytes = cfi_bytes + k;
        if cfi_sn == cfi_need {
            cfi_sn = 0;
            if cfi_need == 0 || cfi_record() != 0 {
                if cfi_err == 0 {
                    cfi_err = CFI_E_TRAIL;
                }
                return 1;
            }
            // a zero-length code: its bytes record is empty
            if cfi_state == 4 && cfi_need == 0 {
                cfi_record();
            }
        }
    }
    return cfi_err != 0;
}

// The end of the snapshot: the last block committed, its root checked
// against the header's. 0 ok, else an error (cfi_err).
fn cfi_end() -> u64 {
    if cfi_err != 0 {
        return cfi_err;
    }
    if cfi_state != 6 {
        cfi_err = CFI_E_TRAIL;
        return cfi_err;
    }
    cs_commit();
    cfi_chunks = cfi_chunks + 1;
    if cs_eq32(bufaddr(cs_head_root), bufaddr(cfi_hdr) + 296) == 0 {
        cfi_err = CFI_E_ROOT;
    }
    return cfi_err;
}
