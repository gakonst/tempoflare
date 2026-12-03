// cf/store_cfg_wasm.tl: the cf store's sizes in the full-state core
// (scripts/cf-full-core.sh CF_STORE_CFG default), cf/store_cfg.tl's
// layout at about half its caches, so the whole core (the follower's own
// globals, its heap and arena, and these) fits the declared memory under
// the isolate's 128 MB (README.md, "The full-state core"):
//
//   accounts   CS_AN 16,384 x 240 B          3.75 MiB (+ tags 0.125 MiB)
//   slots      CS_SN 32,768 x 128 B          4.0 MiB  (+ tags 0.25 MiB)
//   trie rows  CS_NN 4,096 x 1,240 B         4.8 MiB  (+ tags 0.03 MiB)
//   code       CS_CN 64 x 32 KiB             2.0 MiB, one 1 MiB code buffer
//   journal    CS_JRB                        3.0 MiB
//   block diff CS_DFB                        64 KiB (diffs are off: no replicas)
//   lists, sort scratch, trie frames         ~1 MiB
//
// (about 20 MiB: room in the 120 MiB core for the JSON-RPC's 9.25 MiB.)
// A block may write at most CS_DA accounts and CS_DS slots (8,192 and
// 16,384; mainnet blocks write tens to hundreds); the snapshot import
// commits at half of each, so a commit pins at most 4,096 accounts in the
// 16,384-entry cache and 8,192 slots in the 32,768-entry one (8 a set of
// 32 on average).

const CS_ASETS = 512;            // account cache sets (a power of two)
const CS_AWAY = 32;              // ways per set
const CS_AN = 16384;             // CS_ASETS * CS_AWAY entries
const CS_AB = 3932160;           // CS_AN * 240 bytes
const CS_SSETS = 1024;           // slot cache sets (a power of two)
const CS_SWAY = 32;
const CS_SN = 32768;             // CS_SSETS * CS_SWAY entries
const CS_SB = 4194304;           // CS_SN * 128 bytes
const CS_NSETS = 256;            // trie row cache sets (a power of two)
const CS_NWAY = 16;
const CS_NN = 4096;              // CS_NSETS * CS_NWAY rows
const CS_NB = 5079040;           // CS_NN * 1240 bytes
const CS_CSETS = 8;              // code cache sets (a power of two)
const CS_CWAY = 8;
const CS_CN = 64;                // CS_CSETS * CS_CWAY codes
const CS_CHB = 2048;             // CS_CN * 32: their hashes
const CS_CBB = 2097152;          // CS_CN * 32 KiB: their bytes
const CS_JRB = 3145728;          // journal bytes (one block's undo records)
const CS_DA = 8192;              // accounts one block may write (dirty list)
const CS_DS = 16384;             // slots one block may write
const CS_LLN = 33024;            // 2 * (CS_DS + 128): the trie build's leaf list
const CS_DFB = 65536;            // the block diff's buffer (cf/store.tl TLDIFF01; diffs off)
