// fork_skip.tl: fork hygiene for long-lived forked stages, prefix fks_.
// A child forked from the node shares every private page of its parent
// copy-on-write; a page the parent writes afterwards is copied at that
// first write and held twice for as long as the child lives (on a large
// state, the node's written memory twice over). A child that never reads
// the node's large private mappings (its inputs are shared mappings and its
// own globals) forks without them: the parent lists them from
// /proc/self/maps (fks_scan) and advises them MADV_DONTFORK around the
// fork (fks_fork 1 before it, fks_fork 0 after).
//
//   n = (the caller's read of fks_path() into fks_buf(), FKS_MAPB bytes)
//   fks_scan(n, ex, exn, wa, wan)
//       lists every private writable mapping (perms rw-p) of FKS_MIN bytes
//       or more at or above FKS_LOW (2^36: the program's own image, its
//       text, data and bss, lies below and always forks) that misses
//       [ex, ex + exn) (a range the child reads, such as a pool it shares;
//       exn 0: none); fks_priv is 1 when a private mapping (any perms but
//       shared) overlaps [wa, wa + wan) (wan 0: never). Returns the
//       mappings listed (FKS_NR at most; 0 when n > FKS_MAPB, the read
//       failed).
//   fks_fork(on)
//       on 1: MADV_DONTFORK of each listed mapping, on 0: MADV_DOFORK
//       (through mm_fork_idle: store/mpt_mem.tl's madvise in an in-memory
//       build; node/state_disk3.tl's over disk3 advises nothing, so the
//       child forks with them there). Returns the mappings advised.
//   fks_n(), fks_at(q), fks_len(q)
//       the list.
//
// One list: a caller scans, forks and undoes (fks_fork 0) before another
// caller scans (store/state_r3.tl around r3's workers, xe/xe_x4.tl
// around TL_XE=4's sealer). The caller reads the file itself (each build
// has its own reader); this file makes no system call. node/sources.sh
// links it into every STATE_FILES=full build (xe's in-memory builds among
// them, with or without FULL_R3=1) and every disk3 one.

@deterministic;

const FKS_MAPB = 4194304;          // /proc/self/maps bytes read
const FKS_NR = 4096;               // mappings listed at most
const FKS_MIN = 16777216;          // smaller mappings fork with the child
const FKS_LOW = 68719476736;       // 2^36: the program's own image lies below

var fks_mapsp: [u8; 16] = "/proc/self/maps";
var fks_maps: [u8; 4194304];       // the caller's read (BSS: touched as read)
var fks_ra: [u64; 4096];           // the listed mappings: start
var fks_rl: [u64; 4096];           // and length
@range(4096) var fks_nr: u64;
var fks_priv: u64;                 // fks_scan: 1 when a private mapping overlaps [wa, wa + wan)

// The NUL-terminated path the caller reads into fks_buf().
@span(return, 16) fn fks_path() -> u64 {
    return bufaddr(fks_mapsp);
}

@span(return, FKS_MAPB) fn fks_buf() -> u64 {
    return bufaddr(fks_maps);
}

// A hex digit's value, 16 for any other byte.
@total fn fks_hexd(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    return 16;
}

// 1 when [a, b) and [c, c + n) overlap.
@total fn fks_over(a: u64, b: u64, c: u64, n: u64) -> u64 {
    if n == 0 || b <= c || a >= wadd(c, n) {
        return 0;
    }
    return 1;
}

// Mapping [a, b) with perms rw (1: rw-p; sh 1: shared): listed when it is
// one the child never reads, and fks_priv set when it is private over
// [wa, wa + wan).
fn fks_keep(a: u64, b: u64, rw: u64, sh: u64, ex: u64, exn: u64, wa: u64, wan: u64) -> u64 {
    if sh == 0 && fks_over(a, b, wa, wan) == 1 {
        fks_priv = 1;
    }
    if rw == 1 && b > a && wsub(b, a) >= FKS_MIN && a >= FKS_LOW && fks_over(a, b, ex, exn) == 0 {
        let q = fks_nr;
        if q < FKS_NR {
            fks_ra[q] = a;
            fks_rl[q] = wsub(b, a);
            fks_nr = q + 1;
        }
    }
    return 0;
}

// The first n bytes of fks_buf(), /proc/self/maps as read: the list (see
// the top of the file).
fn fks_scan(n: u64, ex: u64, exn: u64, wa: u64, wan: u64) -> u64 {
    fks_nr = 0;
    fks_priv = 0;
    if n > FKS_MAPB {
        return 0;
    }
    // per line "start-end perms ...": st 0 the start, 1 the end, 2 the
    // perms (pc of them read), 3 the rest
    let st = 0;
    let a = 0;
    let b = 0;
    let pc = 0;
    let rw = 1;
    let sh = 0;
    let i = 0;
    while i < n && i < FKS_MAPB fuel FKS_MAPB {
        let c = fks_maps[i];
        if c == 10 {
            fks_keep(a, b, rw, sh, ex, exn, wa, wan);
            st = 0;
            a = 0;
            b = 0;
            pc = 0;
            rw = 1;
            sh = 0;
        } else if st == 0 {
            if c == '-' {
                st = 1;
            } else {
                a = (a << 4) | (fks_hexd(c) & 15);
            }
        } else if st == 1 {
            if c == ' ' {
                st = 2;
            } else {
                b = (b << 4) | (fks_hexd(c) & 15);
            }
        } else if st == 2 {
            if c == ' ' {
                st = 3;
            } else {
                if (pc == 0 && c != 'r') || (pc == 1 && c != 'w') || (pc == 3 && c != 'p') {
                    rw = 0;
                }
                if pc == 3 && c == 's' {
                    sh = 1;
                }
                pc = wadd(pc, 1);
            }
        }
        i = i + 1;
    }
    return fks_nr;
}

// Around the fork: on 1 the listed mappings MADV_DONTFORK, on 0 MADV_DOFORK
// again (mm_fork_idle: see the top of the file).
fn fks_fork(on: u64) -> u64 {
    let n = fks_nr;
    let q = 0;
    while q < n && q < FKS_NR fuel FKS_NR {
        mm_fork_idle(on & 1, fks_ra[q], fks_rl[q]);
        q = q + 1;
    }
    return n;
}

@total fn fks_n() -> u64 {
    return fks_nr;
}

@total fn fks_at(q: u64) -> u64 {
    if q < fks_nr && q < FKS_NR {
        return fks_ra[q];
    }
    return 0;
}

@total fn fks_len(q: u64) -> Len {
    if q < fks_nr && q < FKS_NR {
        return fks_rl[q];
    }
    return 0;
}
