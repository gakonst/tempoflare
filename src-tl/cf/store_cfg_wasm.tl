// cf/store_cfg_wasm.tl: the cf store's sizes in the full-state core
// (scripts/cf-full-core.sh CF_STORE_CFG default), cf/store_cfg.tl's
// layout at about half its caches, so the whole core (the follower's own
// globals, its heap and arena, and these) fits the declared memory under
// the isolate's 128 MB (README.md, "The full-state core"):
//
//   accounts   CS_AN 16,384 x 240 B          3.75 MiB (+ tags 0.125 MiB)
//   slots      CS_SN 65,536 x 128 B          8.0 MiB  (+ tags 0.5 MiB)
//   trie rows  CS_NN 8,192 x 1,240 B         9.7 MiB  (+ tags 0.06 MiB)
//   code       CS_CN 64 x 32 KiB             2.0 MiB, one 1 MiB code buffer
//   journal    CS_JRB                        4.0 MiB
//   block diff CS_DFB                        64 KiB (diffs are off: no replicas)
//   lists, sort scratch, trie frames         ~2 MiB
//
// A block may write at most CS_DA accounts and CS_DS slots (8,192 and
// 32,768; mainnet blocks write tens to hundreds); the snapshot import
// commits at half of each, so a commit pins at most 4,096 accounts in the
// 16,384-entry cache (8 a set of 32 on average) and 16,384 slots in the
// 65,536-entry one.

const CS_ASETS = 512;            // account cache sets (a power of two)
const CS_AWAY = 32;              // ways per set
const CS_AN = 16384;             // CS_ASETS * CS_AWAY entries
const CS_AB = 3932160;           // CS_AN * 240 bytes
const CS_SSETS = 2048;           // slot cache sets (a power of two)
const CS_SWAY = 32;
const CS_SN = 65536;             // CS_SSETS * CS_SWAY entries
const CS_SB = 8388608;           // CS_SN * 128 bytes
const CS_NSETS = 512;            // trie row cache sets (a power of two)
const CS_NWAY = 16;
const CS_NN = 8192;              // CS_NSETS * CS_NWAY rows
const CS_NB = 10158080;          // CS_NN * 1240 bytes
const CS_CSETS = 8;              // code cache sets (a power of two)
const CS_CWAY = 8;
const CS_CN = 64;                // CS_CSETS * CS_CWAY codes
const CS_CHB = 2048;             // CS_CN * 32: their hashes
const CS_CBB = 2097152;          // CS_CN * 32 KiB: their bytes
const CS_JRB = 4194304;          // journal bytes (one block's undo records)
const CS_DA = 8192;              // accounts one block may write (dirty list)
const CS_DS = 32768;             // slots one block may write
const CS_LLN = 65792;            // 2 * (CS_DS + 128): the trie build's leaf list
const CS_DFB = 65536;            // the block diff's buffer (cf/store.tl TLDIFF01; diffs off)
