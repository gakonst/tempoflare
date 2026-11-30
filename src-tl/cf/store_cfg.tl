// cf/store_cfg.tl: the sizes of the Cloudflare state store (cf/store.tl,
// STATE_FILES=cf), fixed at build time (TigerStyle: static allocation).
// Every cache and buffer of the store is a global array of one of these
// sizes; nothing grows. The default fits the store's 64 MiB budget of the
// isolate's 128 MiB (TEMPOFLARE.md, "The state store"):
//
//   accounts   CS_AN 32,768 x 240 B          7.5 MiB  (+ tags 0.25 MiB)
//   slots      CS_SN 131,072 x 128 B        16.0 MiB  (+ tags 1 MiB)
//   trie rows  CS_NN 16,384 x 1,240 B       19.4 MiB  (+ tags 0.125 MiB)
//   code       CS_CN 128 x 32 KiB            4.0 MiB, one 1 MiB code buffer
//   journal    CS_JRB                        6.0 MiB
//   block diff CS_DFB                        4.0 MiB
//   lists, sort scratch, trie frames          ~3.8 MiB
//   total     66,047,040 B = 63.0 MiB (cf/store.tl cs_mem_bytes, printed
//             by drivers/cf_store_dst.tl's "mem=" line)
//
// drivers/cf_store_dst.tl prints the sum of the store's arrays as built
// ("cf_store mem bytes="). tests/cf_store/tiny_cfg.tl is the same file
// with tiny caches (the DST's eviction runs).

const CS_ASETS = 1024;           // account cache sets (a power of two)
const CS_AWAY = 32;              // ways per set
const CS_AN = 32768;             // CS_ASETS * CS_AWAY entries
const CS_AB = 7864320;           // CS_AN * 240 bytes
const CS_SSETS = 4096;           // slot cache sets (a power of two)
const CS_SWAY = 32;
const CS_SN = 131072;            // CS_SSETS * CS_SWAY entries
const CS_SB = 16777216;          // CS_SN * 128 bytes
const CS_NSETS = 1024;           // trie row cache sets (a power of two)
const CS_NWAY = 16;
const CS_NN = 16384;             // CS_NSETS * CS_NWAY rows
const CS_NB = 20316160;          // CS_NN * 1240 bytes
const CS_CSETS = 16;             // code cache sets (a power of two)
const CS_CWAY = 8;
const CS_CN = 128;               // CS_CSETS * CS_CWAY codes
const CS_CHB = 4096;             // CS_CN * 32: their hashes
const CS_CBB = 4194304;          // CS_CN * 32 KiB: their bytes
const CS_JRB = 6291456;          // journal bytes (one block's undo records)
const CS_DA = 16384;             // accounts one block may write (dirty list)
const CS_DS = 65536;             // slots one block may write
const CS_LLN = 131328;           // 2 * (CS_DS + 128): the trie build's leaf list
const CS_DFB = 4194304;          // the block diff's buffer (cf/store.tl TLDIFF01)
