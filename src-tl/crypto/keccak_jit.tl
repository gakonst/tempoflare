// Opt-in generated Keccak-f[1600] for crypto/keccak.tl (build: ...
// crypto/keccak.tl crypto/keccak_f.tl crypto/x86_jit.tl crypto/keccak_jit.tl
// YOURS.tl x86dec.tl crypto/jit_bound.tl), as crypto/sha256_shani.tl is for
// sha256. Each page it builds is checked at setup against keccak.tl's @jit
// consts (crypto/jit_bound.tl, linked last).
//   keccak_use_jit()      keccak_permute (so every sponge, and store/mpt.tl's
//                         node hashing) and keccak256 run x86_jit.tl's
//                         generated code: the AVX-512 lanes-in-registers
//                         code (xjk_build; keccak256 and the sponges keep
//                         the state in registers throughout) when
//                         xjk_have() says the CPU and OS support it, else
//                         the plain x86-64 xj_keccak_build(); returns 2
//                         (AVX-512) or 1 (plain). On AVX-512 it also
//                         builds xjk8_build()'s 8-way code, which
//                         keccak256_many then uses
//   keccak_use_generic()  back to ct_keccak_f; returns 0
// Set xjk_ok = 2 before keccak_use_jit() to force the plain code. All paths
// are constant time and give the same digests (tests/crypto/keccak/run.sh
// and src-tl/tests/crypto_keccak.tl run every vector on each).

// The builders' start-up state: each @trusted helper takes its block once,
// 64-byte aligned inside its own global array (not the arena: a process that
// forks without the arena, store/state_r3.tl's root workers, still hashes
// with them), and fills it with raw stores at constant offsets inside it.
var k_jit_stb: [u8; 960];        // kj_state's block (880 bytes) and its alignment slack
var k_jit_ctlb: [u8; 960];       // kj_ctl's (XJK_CTL)
var k8_ctlb: [u8; 6912];         // kj8_ctl's (K8_SIZE)
@trusted("the plain code's 880-byte state, once: 64-byte aligned inside the 960-byte k_jit_stb; raw stores of krc at +400..+592 inside it")
fn kj_state() -> u64 {
    if k_jit_st == 0 {
        k_jit_st = (bufaddr(k_jit_stb) + 63) & 18446744073709551552;
        let i = 0;
        while i < 24 fuel 24 {
            store64(k_jit_st + 400 + 8 * i, krc[i]);
            i = i + 1;
        }
    }
    return 0;
}

@trusted("the AVX-512 control block (XJK_CTL bytes), once: 64-byte aligned inside the 960-byte k_jit_ctlb; raw stores at constant offsets inside it")
fn kj_ctl() -> u64 {
    if k_jit_ctl == 0 {
        k_jit_ctl = (bufaddr(k_jit_ctlb) + 63) & 18446744073709551552;
        let i = 0;
        while i < XJK_CTL / 8 fuel 109 {
            store64(k_jit_ctl + 8 * i, 0);
            i = i + 1;
        }
        i = 0;
        while i < 24 fuel 24 {
            store64(k_jit_ctl + 16 + 8 * i, krc[i]);
            i = i + 1;
        }
        store8(k_jit_ctl + 608, 0x01);
        store8(k_jit_ctl + 815, 0x80);
    }
    return 0;
}

@trusted("the 8-way control block (K8_SIZE bytes), once: 64-byte aligned inside the 6912-byte k8_ctlb; raw stores at constant offsets inside it")
fn kj8_ctl() -> u64 {
    if k8_ctl == 0 {
        k8_ctl = (bufaddr(k8_ctlb) + 63) & 18446744073709551552;
        let i = 0;
        while i < K8_SIZE / 8 fuel 855 {
            store64(k8_ctl + 8 * i, 0);
            i = i + 1;
        }
        i = 0;
        while i < 24 fuel 24 {
            store64(k8_ctl + 16 + 8 * i, krc[i]);
            i = i + 1;
        }
        store8(k8_ctl + 2480, 0x01);
        store8(k8_ctl + 2687, 0x80);
    }
    return 0;
}

// x86_jit.tl's builders and cpuid probe, and keccak.tl's table init.
@total
fn kj_init() -> u64 {
    return keccak_init();
}

// The builders through crypto/jit_bound.tl, which checks each page against
// keccak.tl's @jit consts (exit 22 when a page is over them).
@total
fn kj_build() -> u64 {
    return jb_build_plain();
}

@total
fn kj_have() -> u64 {
    return xjk_have();
}

@total
fn kj_build_avx() -> u64 {
    return jb_build_avx();
}

@total
fn kj_build8() -> u64 {
    return jb_build8();
}

fn keccak_use_jit() -> u64 {
    // wasm: no generated code, the tl0 path (tl0c/parse.tl TL_WASM)
    if TL_WASM != 0 {
        return keccak_use_generic();
    }
    if k_ready == 0 {
        kj_init();
    }
    kj_state();
    k_jit_fn = kj_build();
    k_jit_avx = 0;
    k_jit8 = 0;
    if kj_have() != 1 {
        return 1;
    }
    kj_ctl();
    k_jit_avx = kj_build_avx();
    kj8_ctl();
    k_jit8 = kj_build8();
    return 2;
}

@total fn keccak_use_generic() -> u64 {
    k_jit_fn = 0;
    k_jit_avx = 0;
    k_jit8 = 0;
    return 0;
}
