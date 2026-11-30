// seed.tl: one 64-bit seed per process for the store's keyed hashes
// (prefix st_seed). The first st_seed64 draws it from the kernel
// (/dev/urandom, through sys.tl's sys_open and the typed read and close;
// when that fails, the realtime and monotonic clocks' nanoseconds and the
// process id, mixed) and every later call returns the same value. A
// process forked after that call inherits it, so the owner calls it
// before it forks and its children hash alike. Tests pin it with
// st_seed_pin before the first st_seed64, so a run repeats.
//
//   st_seed64()        the seed (drawn at the first call)
//   st_seed_pin(s)     tests: the seed st_seed64 returns (before its first call)
//   st_seed_key(i)     the seed's i-th derived 64-bit key (any i): keyed
//                      hashes take theirs from here, so two tables keyed
//                      from one seed stay independent
//
// The record table (store/v3_rt.tl v3t_keys) takes its index hash keys
// here; other keyed tables of the store take theirs the same way.

@deterministic;

var st_seed_v: u64;
var st_seed_done: u64;
var st_seed_rnd: [u8; 16];
var st_seed_path: [u8; 16] = "/dev/urandom";
var st_seed_tsr: [u8; 16];
var st_seed_tsm: [u8; 16];

// A 64-bit finalizer (murmur3's): every input bit reaches every output bit.
@insns(26)
@total fn st_seed_mix(x0: u64) -> u64 {
    let x = x0 ^ (x0 >> 33);
    x = wmul(x, 0xff51afd7ed558ccd);
    x = x ^ (x >> 33);
    x = wmul(x, 0xc4ceb9fe1a85ec53);
    return x ^ (x >> 33);
}

// tests: the seed st_seed64 returns from now on.
fn st_seed_pin(s: u64) -> u64 {
    st_seed_v = s;
    st_seed_done = 1;
    return 0;
}

fn st_seed64() -> u64 {
    if st_seed_done == 1 {
        return st_seed_v;
    }
    st_seed_v = st_seed_draw();
    st_seed_done = 1;
    return st_seed_v;
}

// The seed's i-th key.
fn st_seed_key(i: u64) -> u64 {
    return st_seed_mix(wadd(st_seed64(), wmul(wadd(i, 1), 0x9E3779B97F4A7C15)));
}

// The seed's source (kernel randomness, else clocks and pid): keyed tables
// must not let it change a result (det.tl 206-208).
world st_seed_os { rand: st_seed_draw; }

fn st_seed_draw() -> u64 {
    let fd = sys_open(bufaddr(st_seed_path), 524288, 0);
    if slt(fd, 0) == 0 {
        let got = syscall6(0, fd, bufaddr(st_seed_rnd), 8, 0, 0, 0);
        syscall6(3, fd, 0, 0, 0, 0, 0);
        if got == 8 {
            let v = 0;
            let i = 0;
            while i < 8 fuel 8 {
                v = (v << 8) | st_seed_rnd[i];
                i = i + 1;
            }
            return v;
        }
    }
    syscall6(228, 0, bufaddr(st_seed_tsr), 0, 0, 0, 0);
    syscall6(228, 1, bufaddr(st_seed_tsm), 0, 0, 0, 0);
    let pid = syscall6(39, 0, 0, 0, 0, 0, 0);
    let x = st_seed_mix(wadd(load64(bufaddr(st_seed_tsr)), wmul(load64(bufaddr(st_seed_tsr) + 8), 0x9E3779B97F4A7C15)));
    x = st_seed_mix(x ^ wadd(load64(bufaddr(st_seed_tsm)), wmul(load64(bufaddr(st_seed_tsm) + 8), 0xC2B2AE3D27D4EB4F)));
    return st_seed_mix(x ^ wmul(pid, 0x165667B19E3779F9));
}
